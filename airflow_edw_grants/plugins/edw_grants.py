import os
import re

import pandas as pd
import psycopg2
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
try:
    from airflow.sdk.bases.hook import BaseHook  # Airflow 3
except ImportError:
    from airflow.hooks.base import BaseHook  # Airflow 2 fallback
from airflow.models import Variable
from airflow.plugins_manager import AirflowPlugin
from pydantic import BaseModel
from sqlalchemy import (
    Column,
    MetaData,
    String,
    Table,
    case,
    func,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import dialect as PGDialect

# Use the PostgreSQL dialect for query compilation only — execution goes
# through psycopg2 directly so SQLAlchemy never connects to Redshift
# (avoids the "standard_conforming_strings" incompatibility).
_compile_dialect = PGDialect()

URL_PREFIX = "/edw_grants"

app = FastAPI()
_template_dir = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=_template_dir)

_metadata = MetaData()
# Use lowercase table names so the PostgreSQL dialect doesn't quote them,
# keeping them case-insensitive on Redshift.
pg_user_t = Table(
    "pg_user", _metadata, Column("usename", String), Column("passwd", String), Column("usesuper", String), schema="pg_catalog"
)
svv_roles_t = Table(
    "svv_roles", _metadata, Column("role_name", String), schema="pg_catalog"
)


# ---------------------------------------------------------------------------
# Identifier helpers
# ---------------------------------------------------------------------------

def sanitize_identifier(identifier):
    if re.match(r"^[A-Za-z0-9_]+$", identifier):
        return
    if re.match(r"^[A-Za-z0-9_.@:\-+]+$", identifier):
        return
    raise ValueError(f"Invalid identifier format: {identifier}")


def sanitize_identifiers(identifiers):
    for identifier in identifiers:
        sanitize_identifier(identifier)


def quote_identifier(identifier):
    """Wrap in double-quotes when the identifier contains characters beyond simple alphanumeric (e.g. IAM:user@domain.com)."""
    if not re.match(r"^[A-Za-z0-9_]+$", identifier):
        escaped = identifier.replace('"', '""')
        return f'"{escaped}"'
    return identifier


def is_iam_user(username: str) -> bool:
    return username.upper().startswith("IAM:")


# ---------------------------------------------------------------------------
# Connection helpers — psycopg2 direct, no SQLAlchemy engine
# ---------------------------------------------------------------------------

def _conn_info() -> dict:
    conn_name = Variable.get(
        "redshift_connection_grants_name", default_var="edw_con"
    )
    conn = BaseHook.get_connection(conn_name)
    return {
        "host": conn.host or "",
        "port": conn.port or 5439,
        "user": conn.login or "",
        "password": conn.password or "",
        "dbname": conn.schema or "",
        "connect_timeout": 30,
    }


def _raw_conn():
    """Open a fresh psycopg2 connection to Redshift."""
    return psycopg2.connect(**_conn_info())


def get_edw_database() -> str:
    return _conn_info()["dbname"]


def _sql(query) -> str:
    """Compile a SQLAlchemy query to a plain SQL string."""
    return str(
        query.compile(
            dialect=_compile_dialect, compile_kwargs={"literal_binds": True}
        )
    )


# ---------------------------------------------------------------------------
# Data access — read
# ---------------------------------------------------------------------------

def get_all_roles_list() -> list[str]:
    query = select(svv_roles_t.c.role_name.label("role_name"))
    conn = _raw_conn()
    try:
        df = pd.read_sql(_sql(query), con=conn)
    finally:
        conn.close()
    return df["role_name"].tolist()


def get_roles_dependencies() -> list[dict]:
    downstream = svv_roles_t.alias("dependent_roles")
    upstream = svv_roles_t.alias("roles")
    query = (
        select(
            downstream.c.role_name.label("role_downstream"),
            upstream.c.role_name.label("role_upstream"),
        )
        .where(
            func.role_is_member_of(downstream.c.role_name, upstream.c.role_name)
            | (downstream.c.role_name == upstream.c.role_name)
        )
        .distinct()
    )
    conn = _raw_conn()
    try:
        df = pd.read_sql(_sql(query), con=conn)
    finally:
        conn.close()
    df = (
        df.groupby("role_downstream")["role_upstream"]
        .agg(lambda x: list(set(x)))
        .reset_index()
    )
    return df.sort_values(by=["role_downstream"]).to_dict("records")


def get_users(database_name: str) -> list[dict]:
    query = select(
        pg_user_t.c.usename.label("username"),
        pg_user_t.c.passwd.label("passwd"),
        pg_user_t.c.usesuper.label("usesuper"),
        svv_roles_t.c.role_name,
        func.has_database_privilege(
            pg_user_t.c.usename, database_name, "CREATE"
        ).label("can_create"),
    ).select_from(
        pg_user_t.outerjoin(
            svv_roles_t,
            func.user_is_member_of(
                pg_user_t.c.usename, svv_roles_t.c.role_name
            ),
        )
    )
    conn = _raw_conn()
    try:
        df = pd.read_sql(_sql(query), con=conn)
    finally:
        conn.close()
    df_roles = (
        df.groupby("username")["role_name"]
        .agg(lambda x: list(set(x)))
        .reset_index()
    )
    df_unique = df[["username", "can_create", "passwd", "usesuper"]].drop_duplicates()
    df = df_unique.merge(df_roles, on="username")
    df["disabled"] = df["passwd"] == "disabled"
    df["superuser"] = df["usesuper"].astype(bool)
    return df.sort_values(by=["username"]).to_dict("records")


# ---------------------------------------------------------------------------
# Data access — role grants diff
# ---------------------------------------------------------------------------

def _roles_roles_query(role_name, must_granted_list=None):
    if must_granted_list is None:
        must_granted_list = []
    return (
        select(
            svv_roles_t.c.role_name.label("object_name"),
            func.role_is_member_of(
                role_name, svv_roles_t.c.role_name
            ).label("granted"),
            case(
                (svv_roles_t.c.role_name.in_(must_granted_list), True),
                else_=False,
            ).label("must_granted"),
        )
        .where(svv_roles_t.c.role_name != role_name)
        .cte()
    )


def _users_roles_query(user_name, must_granted_list=None):
    if must_granted_list is None:
        must_granted_list = []
    return select(
        svv_roles_t.c.role_name.label("object_name"),
        func.user_is_member_of(
            user_name, svv_roles_t.c.role_name
        ).label("granted"),
        case(
            (svv_roles_t.c.role_name.in_(must_granted_list), True),
            else_=False,
        ).label("must_granted"),
    ).cte()


def _grant_revoke_query(base_query):
    return select(
        base_query.c.object_name,
        (base_query.c.granted != base_query.c.must_granted).label(
            "ind_relevant"
        ),
        case(
            (base_query.c.must_granted == text("True"), "grant"),
            else_="revoke",
        ).label("grant_type"),
    )


def _compute_grants(base_query) -> list[dict]:
    conn = _raw_conn()
    try:
        df = pd.read_sql(_sql(_grant_revoke_query(base_query)), con=conn)
    finally:
        conn.close()
    return df[df["ind_relevant"]].to_dict("records")


def _apply_grants(grants, object_name, grant_q, revoke_q):
    sanitize_identifiers([g["grant_type"] for g in grants] + [object_name])
    quoted = quote_identifier(object_name)
    conn = _raw_conn()
    try:
        cur = conn.cursor()
        for g in grants:
            q = (grant_q if g["grant_type"] == "grant" else revoke_q).format(
                object_name=quoted, up_role_name=g["object_name"]
            )
            print(f"PLUGIN QUERY: {q}")
            cur.execute(q)
        conn.commit()
        cur.close()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def edit_roles_roles(role_name, must_granted_list):
    _apply_grants(
        _compute_grants(_roles_roles_query(role_name, must_granted_list)),
        role_name,
        "grant role {up_role_name} to role {object_name}",
        "revoke role {up_role_name} from role {object_name}",
    )


def edit_users_roles(user_name, must_granted_list):
    _apply_grants(
        _compute_grants(_users_roles_query(user_name, must_granted_list)),
        user_name,
        "grant role {up_role_name} to {object_name}",
        "revoke role {up_role_name} from {object_name}",
    )


def _execute(statements: list[tuple]):
    """Run a list of (sql_string, psycopg2_params) in one transaction."""
    conn = _raw_conn()
    try:
        cur = conn.cursor()
        for sql, params in statements:
            print(f"PLUGIN QUERY: {sql}")
            cur.execute(sql, params)
        conn.commit()
        cur.close()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _validate_redshift_password(password: str) -> str | None:
    if not any(c.isupper() for c in password):
        return "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return "Password must contain at least one digit."
    return None


# ---------------------------------------------------------------------------
# Pydantic request models
# ---------------------------------------------------------------------------

class DeleteRoleBody(BaseModel):
    role_downstream: str


class DeleteUserBody(BaseModel):
    user_name: str


class DisableUserBody(BaseModel):
    user_name: str


class EnableUserBody(BaseModel):
    user_name: str
    password: str


class UpdateDbGrantBody(BaseModel):
    username: str
    status: str


class EditRoleBody(BaseModel):
    role_name: str
    roles: list[str]


class EditUserBody(BaseModel):
    user_name: str
    roles: list[str]


class UpdatePasswordBody(BaseModel):
    user_name: str
    password: str


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def main(request: Request, flash: str = None):
    try:
        database_name = get_edw_database()
        roles = get_roles_dependencies()
        users = get_users(database_name)
        error = None
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        roles, users, error = [], [], f"Could not connect to EDW: {e}"
    return templates.TemplateResponse(request, "edw_grants.html", {
        "roles": roles,
        "users": users,
        "error": error,
        "flash": flash,
        "prefix": URL_PREFIX,
    })


@app.delete("/delete_role")
async def delete_role(body: DeleteRoleBody):
    try:
        sanitize_identifiers([body.role_downstream])
        _execute([(f"drop role {body.role_downstream}", None)])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed"}, status_code=500)


@app.delete("/delete_user")
async def delete_user(body: DeleteUserBody):
    try:
        sanitize_identifiers([body.user_name])
        quoted = quote_identifier(body.user_name)
        _execute([(f"drop user {quoted}", None)])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed"}, status_code=500)


@app.put("/disable_user")
async def disable_user(body: DisableUserBody):
    try:
        sanitize_identifiers([body.user_name])
        quoted = quote_identifier(body.user_name)
        _execute([(f"ALTER USER {quoted} PASSWORD DISABLE", None)])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed"}, status_code=500)


@app.put("/enable_user")
async def enable_user(body: EnableUserBody):
    pw_error = _validate_redshift_password(body.password)
    if pw_error:
        return JSONResponse({"Status": "Failed", "message": pw_error}, status_code=400)
    try:
        sanitize_identifiers([body.user_name])
        quoted = quote_identifier(body.user_name)
        _execute([(f"ALTER USER {quoted} PASSWORD %s", (body.password,))])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed", "message": str(e)}, status_code=500)


@app.put("/update_password")
async def update_password(body: UpdatePasswordBody):
    pw_error = _validate_redshift_password(body.password)
    if pw_error:
        return JSONResponse({"Status": "Failed", "message": pw_error}, status_code=400)
    try:
        sanitize_identifiers([body.user_name])
        quoted = quote_identifier(body.user_name)
        _execute([(f"ALTER USER {quoted} PASSWORD %s", (body.password,))])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed", "message": str(e)}, status_code=500)


@app.get("/add_role_page", response_class=HTMLResponse)
async def add_role_page_get(request: Request):
    try:
        all_roles = get_all_roles_list()
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        all_roles = []
    return templates.TemplateResponse(request, "add_role.html", {
        "all_roles": all_roles,
        "prefix": URL_PREFIX,
    })


@app.post("/add_role_page")
async def add_role_page_post(
    role_name: str = Form(...),
    roles: list[str] = Form(default=[]),
):
    try:
        sanitize_identifiers([role_name] + roles)
        stmts = [(f"create role {role_name}", None)]
        for r in roles:
            stmts.append((f"grant role {r} to role {role_name}", None))
        _execute(stmts)
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
    return RedirectResponse(url=f"{URL_PREFIX}/", status_code=302)


@app.get("/edit_role_page/{role_name}/{roles}", response_class=HTMLResponse)
async def edit_role_page_get(request: Request, role_name: str, roles: str):
    try:
        all_roles = get_all_roles_list()
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        all_roles = []
    return templates.TemplateResponse(request, "edit_role.html", {
        "role_name": role_name,
        "current_roles": [r for r in roles.split(",") if r],
        "all_roles": all_roles,
        "prefix": URL_PREFIX,
    })


@app.put("/edit_role_page/{role_name}/{roles}")
async def edit_role_page_put(role_name: str, roles: str, body: EditRoleBody):
    try:
        edit_roles_roles(body.role_name, body.roles)
        return JSONResponse({
            "message": "Role updated successfully",
            "role_name": body.role_name,
            "roles": body.roles,
        })
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"message": "Failed"}, status_code=500)


@app.get("/edit_user_page/{user_name}/{roles}", response_class=HTMLResponse)
async def edit_user_page_get(request: Request, user_name: str, roles: str):
    try:
        all_roles = get_all_roles_list()
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        all_roles = []
    return templates.TemplateResponse(request, "edit_user.html", {
        "user_name": user_name,
        "current_roles": [r for r in roles.split(",") if r],
        "all_roles": all_roles,
        "prefix": URL_PREFIX,
    })


@app.put("/edit_user_page/{user_name}/{roles}")
async def edit_user_page_put(user_name: str, roles: str, body: EditUserBody):
    try:
        edit_users_roles(body.user_name, body.roles)
        return JSONResponse({
            "message": "User updated successfully",
            "roles": body.roles,
        })
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"message": "Failed"}, status_code=500)


@app.get("/add_user_page", response_class=HTMLResponse)
async def add_user_page_get(request: Request, error: str = None):
    try:
        all_roles = get_all_roles_list()
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        all_roles = []
    return templates.TemplateResponse(request, "add_user.html", {
        "all_roles": all_roles,
        "error": error,
        "prefix": URL_PREFIX,
    })


@app.post("/add_user_page")
async def add_user_page_post(
    username: str = Form(...),
    password: str = Form(default=""),
    roles: list[str] = Form(default=[]),
    can_edit_database: str = Form(default=""),
):
    iam = is_iam_user(username)

    if not iam:
        pw_error = _validate_redshift_password(password)
        if pw_error:
            return RedirectResponse(
                url=f"{URL_PREFIX}/add_user_page?error={pw_error}",
                status_code=302,
            )

    try:
        database_name = get_edw_database()
        sanitize_identifiers([username, database_name] + roles)
        quoted_username = quote_identifier(username)

        stmts: list[tuple] = []
        if iam:
            stmts.append(
                (f"create user {quoted_username} password disable", None)
            )
        else:
            # psycopg2 %s binding for the password value (safe for special chars)
            stmts.append(
                (f"create user {quoted_username} password %s", (password,))
            )
        for r in roles:
            stmts.append((f"grant role {r} to {quoted_username}", None))
        if can_edit_database:
            stmts.append(
                (
                    f"grant create on database {database_name}"
                    f" to {quoted_username}",
                    None,
                )
            )
        _execute(stmts)
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
    return RedirectResponse(url=f"{URL_PREFIX}/", status_code=302)


@app.put("/update_edit_db_grant")
async def update_edit_db_grant(body: UpdateDbGrantBody):
    try:
        database_name = get_edw_database()
        sanitize_identifiers([body.username, database_name])
        quoted_username = quote_identifier(body.username)
        if body.status == "true":
            q = (
                f"grant create on database {database_name}"
                f" to {quoted_username}"
            )
        else:
            q = (
                f"revoke create on database {database_name}"
                f" from {quoted_username}"
            )
        _execute([(q, None)])
        return JSONResponse({"Status": "Succeeded"})
    except Exception as e:
        print(f"PLUGIN FAILURE: {e}")
        return JSONResponse({"Status": "Failed"}, status_code=500)


# ---------------------------------------------------------------------------
# Plugin registration
# ---------------------------------------------------------------------------

class AirflowEdwGrantsPlugin(AirflowPlugin):
    name = "edw_grants_plugin"
    fastapi_apps = [{
        "app": app,
        "url_prefix": "/edw_grants",
        "name": "EDW Grants",
    }]
    external_views = [{
        "name": "Permissions",
        "href": "/edw_grants/",
        "destination": "nav",
        "category": "browse",
        "url_route": "edw_grants",
    }]
