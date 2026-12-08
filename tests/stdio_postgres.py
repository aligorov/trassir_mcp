"""End-to-end smoke test. Starts its own PostgreSQL cluster and HTTPS fixture."""
import argparse
import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection
import json
from pathlib import Path
import pwd
import os
import select
import shutil
import socket as sockets
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
JPEG = (ROOT / "tests/fixtures/pixel.jpg").read_bytes()
ROLE = "trassir_mcp"
PORT = "55433"  # Socket filenames are inside a fresh private directory.
FIXTURE_PASSWORD = "synthetic-user-only"
FIXTURE_SID = "mock-session-identity"
SDK_PASSWORD = "synthetic-sdk-only"
SDK_SID = "mock-sdk-session"
HEALTH = dict(disks="1", database="1", channels_total="1", channels_online="1", uptime="13")
ANALYTICS_OPERATIONS = {
    "pg_list_tables", "pg_describe_table", "pg_query_readonly", "pg_search_analytics",
}


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=40, capture_output=True, text=True, **kwargs)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        request = urlsplit(self.path)
        params = parse_qs(request.query)
        self.server.paths.append(request.path)
        if request.path == "/login" and params == {"username": ["viewer"], "password": [FIXTURE_PASSWORD]}:
            payload = {"success": 1, "sid": FIXTURE_SID}
        elif request.path == "/login" and params == {"password": [SDK_PASSWORD]}:
            self.server.sdk_logins += 1
            sid = SDK_SID if self.server.sdk_logins == 1 else f"{SDK_SID}-{self.server.sdk_logins}"
            payload = {"success": 1, "sid": sid}
        elif request.path == "/objects/" and set(params) == {"sid"} and params["sid"][0].startswith(SDK_SID):
            payload = [
                {"name":"Fixture channel", "guid":"cam01", "class":"Channel", "parent":"device01"},
                {"name":"Fixture device", "guid":"device01", "class":"IP Device", "parent":"server01",
                 "password":FIXTURE_PASSWORD},
            ]
        elif request.path == "/events" and params == {"password": [SDK_PASSWORD]}:
            payload = [{"timestamp":"1393398252126919", "type":"Motion Start", "origin":"cam01"},
                       {"timestamp":"1393398253201923", "type":"Motion Stop", "origin":"cam01"}]
        elif request.path in ("/events", "/lpr_events", "/pos_events") and (
            set(params) == {"sid"} and params["sid"][0].startswith(SDK_SID + "-")
        ):
            if request.path == self.server.failing_stream_once:
                self.server.failing_stream_once = None
                self.send_bytes(200, "application/json", b'{"success":"0","error_code":"no session"}')
                return
            key = (request.path, params["sid"][0])
            read = self.server.stream_reads.get(key, 0)
            self.server.stream_reads[key] = read + 1
            timestamp = str(1393398252126919 + read)
            if request.path == "/events":
                payload = [{"timestamp": timestamp, "type":"Motion Start", "origin":"cam01",
                            "username":FIXTURE_PASSWORD}]
            elif request.path == "/lpr_events":
                payload = [{"time_bestview":timestamp,"id":"1","channel":"cam01","server":"fixture",
                            "plate":"TEST","track_points":FIXTURE_PASSWORD}]
            else:
                payload = [{"event_timestamp":timestamp,"type":"POSNG_POSITION_ADD","op_id":"A",
                            "pos_terminal":"Fixture Terminal","text":FIXTURE_PASSWORD}]
        elif request.path == "/channels" and params == {"sid": [FIXTURE_SID]}:
            local = {"guid":"cam01","name":"Fixture channel","rights":"1","have_mainstream":"1"}
            remote = {**local,"name":"Remote channel","server_guid":"remote01"}
            unique = {**local,"guid":"cam02","name":"Second local channel"}
            payload = {"channels":[local,unique],"remote_channels":[remote],"zombies":[]}
        elif request.path == "/health" and params == {"sid": [FIXTURE_SID]}:
            if self.server.health_failure is not None:
                status, error = self.server.health_failure
                self.send_bytes(status, "application/json", json.dumps(error).encode())
                return
            payload = HEALTH
        elif request.path == "/settings/health/db_connected" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory":"health/", "name":"db_connected", "type":"integer",
                       "value":"1", "private":FIXTURE_PASSWORD}
        elif request.path == "/settings/channels/cam02/detectors_source_stream" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory":"channels/cam02/", "name":"detectors_source_stream", "type":"integer",
                       "value":"2", "private":FIXTURE_PASSWORD}
        elif request.path == "/settings/ip_cameras/ip_camera_add/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name":"ip_camera_add", "type":"GrabberAddStep1",
                       "subdirs":["ONVIF", "RTSP"], "values":["create_password"]}
        elif request.path == "/settings/users/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name":"users", "type":"UsersFolder",
                       "subdirs":["user_add", "z-viewer", "AGroup"], "values":["local_operator"]}
        elif request.path == "/settings/users/AGroup/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name":"AGroup", "type":"Group", "subdirs":[], "values":["name", "acl"]}
        elif request.path == "/settings/users/z-viewer/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name":"z-viewer", "type":"User", "subdirs":[],
                       "values":["name", "group", "acl", "password"]}
        elif request.path == "/settings/users/z-viewer/name" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory":"users/z-viewer/", "name":"name", "type":"string", "value":"Viewer"}
        elif request.path == "/settings/users/z-viewer/group" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory":"users/z-viewer/", "name":"group", "type":"string", "value":"AGroup"}
        elif request.path == "/settings/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": "settings", "type": "SettingsRoot",
                       "subdirs": ["webserver", "channels", "ip_cameras", "scripts", "health"], "values": []}
        elif request.path == "/settings/webserver/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": "webserver", "type": "WebServer",
                       "subdirs": [], "values": ["http_port", "enable_https", "api_secret"]}
        elif request.path == "/settings/webserver/http_port" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory": "webserver/", "name": "http_port", "type": "integer",
                       "value": str(self.server.webserver_port)}
        elif request.path == "/settings/webserver/enable_https" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory": "webserver/", "name": "enable_https", "type": "integer", "value": "1"}
        elif request.path.startswith("/settings/webserver/http_port=") and params == {"sid": [FIXTURE_SID]}:
            new_val = request.path.split("=", 1)[1]
            self.server.webserver_port = int(new_val)
            payload = {"success": 1}
        elif request.path == "/settings/ip_cameras/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": "ip_cameras", "type": "IpCameras", "subdirs": ["ip_camera_add"], "values": ["more_channels_licensed"]}
        elif request.path == "/settings/ip_cameras/more_channels_licensed" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory": "ip_cameras/", "name": "more_channels_licensed", "type": "integer", "value": "16"}
        elif request.path == "/settings/scripts/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": "scripts", "type": "Scripts", "subdirs": [], "values": []}
        elif request.path in ("/settings/channels/cam01/", "/settings/channels/cam02/") and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": request.path.strip("/").split("/")[-1], "type": "Channel", "subdirs": [], "values": []}
        elif request.path == "/settings/health/" and params == {"sid": [FIXTURE_SID]}:
            payload = {"name": "health", "type": "Health", "subdirs": [], "values": ["db_connected", "license_id"]}
        elif request.path == "/settings/health/license_id" and params == {"sid": [FIXTURE_SID]}:
            payload = {"directory": "health/", "name": "license_id", "type": "string", "value": "FIXTUREKEY1"}
        elif request.path == "/screenshot" and params in (
            {"sid": [FIXTURE_SID], "channel": ["cam01"]},
            {"sid": [FIXTURE_SID], "channel": ["cam02"]},
        ):
            self.send_bytes(200, "image/jpeg", JPEG)
            return
        else:
            self.send_bytes(400, "application/json", b'{"success":0,"error_code":"fixture mismatch"}')
            return
        self.send_bytes(200, "application/json", json.dumps(payload).encode())

    def send_bytes(self, status, content_type, data):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def https_fixture(tmp):
    cert = tmp / "ca.pem"
    key = tmp / "ca.key"
    cert_path = tmp / "server.pem"
    key_path = tmp / "server.key"
    csr = tmp / "server.csr"
    extensions = tmp / "server.ext"
    extensions.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                          "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Local test CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash", "-keyout", key, "-out", cert])
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
         "-keyout", key_path, "-out", csr])
    run(["openssl", "x509", "-req", "-in", csr, "-CA", cert, "-CAkey", key, "-CAcreateserial",
         "-days", "1", "-out", cert_path, "-extfile", extensions])
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.paths = []
        server.health_failure = None
        server.sdk_logins = 0
        server.webserver_port = 8080
        server.stream_reads = {}
        server.failing_stream_once = None
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server, cert.read_text()
        finally:
            server.shutdown()
            worker.join()


@contextmanager
def postgres(pg_bin, tmp, *, admin_role=False):
    data = tmp / "pg"
    socket = tmp / "s"
    socket.mkdir(mode=0o700)
    owner = pwd.getpwuid(os.getuid()).pw_name
    # No user or app configuration inherited by libpq.
    def pg(name, *args, **kwargs):
        return run([pg_bin / name, *args], env={"LC_ALL": "C"}, **kwargs)
    pg("initdb", "-D", data, "-U", owner, "--auth-local=peer", "--auth-host=reject",
       "--locale=C", "--encoding=UTF8")
    with (data / "postgresql.conf").open("a") as f:
        f.write(f"\nlisten_addresses = ''\nunix_socket_directories = '{socket}'\nport = {PORT}\n")
    with (data / "pg_ident.conf").open("a") as f:
        f.write(f"\nmcp_e2e {owner} {ROLE}\n")
        if admin_role:
            f.write(f"mcp_e2e {owner} trassir_admin\n")
    hba = data / "pg_hba.conf"
    rules = f"local {ROLE},events_fixture {ROLE} peer map=mcp_e2e\n"
    if admin_role:
        rules += f"local {ROLE} trassir_admin peer map=mcp_e2e\n"
    hba.write_text(rules + hba.read_text())
    pg("pg_ctl", "-D", data, "-l", tmp / "postgres.log", "-w", "start")
    started = True
    def stop():
        nonlocal started
        if started:
            pg("pg_ctl", "-D", data, "-w", "-m", "fast", "stop")
            started = False
    def sql(text, db=ROLE, args=(), role=owner):
        return pg("psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-h", str(socket),
                  "-p", PORT, "-U", role, "-d", db, *args, input=text)
    try:
        sql("CREATE ROLE trassir_mcp LOGIN;", db="postgres")
        if admin_role:
            sql("CREATE ROLE trassir_admin LOGIN NOINHERIT;", db="postgres")
        sql("CREATE DATABASE trassir_mcp;", db="postgres")
        sql((ROOT / "migrations/001_registry.sql").read_text())
        privileges = sql("SELECT has_table_privilege(current_user, 'mcp_registry.servers', 'SELECT'), "
                         "has_table_privilege(current_user, 'mcp_registry.enabled_servers', 'SELECT'), "
                         "has_table_privilege(current_user, 'mcp_registry.settings', 'UPDATE');",
                         args=("-A", "-t"), role=ROLE)
        assert privileges.stdout.strip() == "f|t|f"
        yield socket, sql, stop
    finally:
        stop()


def check_migrations(pg_bin):
    for name in ("policy", "journal", "analytics", "admin"):
        test = ROOT / f"tests/registry_{name}.sql"
        with TemporaryDirectory(prefix=f"tr-{name}-", dir="/tmp") as temporary:
            with postgres(pg_bin, Path(temporary), admin_role=name == "admin") as (_, sql, _):
                if name in ("analytics", "admin"):
                    sql((ROOT / "migrations/002_profiles_policy.sql").read_text())
                sql("", args=("-q", "-f", test))
        print(f"OK: {test.name} in isolated PostgreSQL.", flush=True)


def check_admin(binary, pg_bin):
    with TemporaryDirectory(prefix="tr-web-", dir="/tmp") as temporary:
        tmp = Path(temporary)
        with postgres(pg_bin, tmp, admin_role=True) as (socket_dir, sql, _), https_fixture(tmp) as (fixture, cert):
            sql((ROOT / "migrations/002_profiles_policy.sql").read_text())
            sql((ROOT / "migrations/005_admin.sql").read_text())
            with sockets.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                web_port = reservation.getsockname()[1]
            origin = f"http://127.0.0.1:{web_port}"
            db_args = ["--socket-dir", socket_dir, "--port", PORT]
            token_args = [binary, "admin", "token", *db_args]

            def request(method, path, payload=None, *, token=None, extra=None):
                headers = {} if extra is None else dict(extra)
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                if payload is not None:
                    headers["Content-Type"] = "application/json"
                conn = HTTPConnection("127.0.0.1", web_port, timeout=15)
                try:
                    conn.request(method, path, json.dumps(payload) if payload is not None else None, headers)
                    response = conn.getresponse()
                    return response.status, dict(response.headers), response.read()
                finally:
                    conn.close()

            with subprocess.Popen(
                [binary, "admin", "serve", *db_args, "--listen", f"127.0.0.1:{web_port}",
                 "--origin", origin],
                cwd=tmp, env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as panel:
                try:
                    for _ in range(50):
                        try:
                            status, headers, page = request("GET", "/")
                            break
                        except ConnectionRefusedError:
                            assert panel.poll() is None, "admin process stopped"
                            time.sleep(0.1)
                    else:
                        raise AssertionError("admin panel did not start")
                    assert status == 200 and b"TRASSIR MCP" in page
                    assert "frame-ancestors 'none'" in headers["content-security-policy"]
                    assert request("GET", "/app.css")[0] == request("GET", "/app.js")[0] == 200
                    assert request("GET", "/api/servers")[0] == 401
                    assert request("GET", "/", extra={"Host": "untrusted.invalid"})[0] == 403
                    token = run(token_args, env={}).stdout.strip()
                    assert len(token) == 43
                    assert request("GET", "/api/servers", token=token, extra={"Origin": "http://untrusted.invalid"})[0] == 403
                    servers = "/api/servers"
                    row = {
                        "id": "demo", "name": "Demo", "url": f"https://127.0.0.1:{fixture.server_port}",
                        "username": "viewer", "password": FIXTURE_PASSWORD,
                        "sdk_password": SDK_PASSWORD, "ca_pem": cert, "enabled": True,
                        "read_only": True, "screenshot_profile": "dssl_query",
                        "operations": ["list_servers", "check_server_health"],
                    }
                    assert request("POST", servers, row, token=token)[0] == 201
                    assert request("POST", servers, row, token=token)[0] == 409
                    status, _, body = request("GET", servers, token=token)
                    assert status == 200
                    public = json.loads(body)["servers"][0]
                    assert public["id"] == "demo" and public["has_ca"] and public["has_sdk_password"]
                    assert not ({"password", "sdk_password", "ca_pem"} & public.keys())
                    assert FIXTURE_PASSWORD.encode() not in body and SDK_PASSWORD.encode() not in body
                    node = servers + "/demo"
                    edit = {key: value for key, value in row.items()
                            if key not in {"id", "password", "sdk_password", "ca_pem", "operations"}}
                    assert request("PATCH", node, {**edit, "url": "https://different.invalid"}, token=token)[0] == 400
                    assert request("PATCH", node, {**edit, "ca_pem": "not-a-cert"}, token=token)[0] == 400
                    assert request("PATCH", node, {**edit, "name": "Renamed", "enabled": False}, token=token)[0] == 200
                    status, _, body = request("POST", node + "/check", {}, token=token)
                    assert status == 200 and json.loads(body) == {"ok": True, "health": HEALTH}
                    visible = sql("SELECT count(*) FROM mcp_registry.enabled_servers;", args=("-At",), role=ROLE)
                    assert visible.stdout.strip() == "0"
                    rotated = run(token_args, env={}).stdout.strip()
                    assert request("GET", servers, token=token)[0] == 401
                    assert request("PATCH", node, {**edit, "sdk_password": "", "ca_pem": ""}, token=rotated)[0] == 200
                    status, _, body = request("GET", servers, token=rotated)
                    public = json.loads(body)["servers"][0]
                    assert status == 200 and public["enabled"] and not public["has_ca"] and not public["has_sdk_password"]
                    assert public["operations"] == ["check_server_health", "list_servers"]
                finally:
                    panel.terminate()
                    panel.wait(timeout=5)
    print("OK: local web API, token rotation, connection edit, TLS health check and credential isolation.", flush=True)


class Stdio:
    def __init__(self, process):
        self.process = process
        self.seq = 0

    def send(self, method, params, notify=False):
        body = {"jsonrpc":"2.0", "method":method, "params":params}
        if not notify:
            self.seq += 1
            body["id"] = self.seq
        self.process.stdin.write(json.dumps(body) + "\n")
        self.process.stdin.flush()
        if notify:
            return None
        if not select.select([self.process.stdout], [], [], 25)[0]:
            raise TimeoutError(f"No response to {method}")
        output = self.process.stdout.readline()
        if not output:
            raise AssertionError(f"Server exited before responding to {method}")
        result = json.loads(output)
        assert result.get("id") == self.seq and "result" in result, result
        return result["result"]

    def tool(self, name, args=None, *, expect_error=False):
        result = self.send("tools/call", {"name": name, "arguments": args or {}})
        assert bool(result.get("isError")) == expect_error, (name, result)
        return result["content"][0]


def check_analytics(client, sql, socket):
    args = {"server_id": "fixture"}
    denied_before = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
    assert ANALYTICS_OPERATIONS.isdisjoint(denied_before)
    sql("CREATE DATABASE events_fixture;", db="postgres")
    sql("""
        REVOKE ALL ON DATABASE events_fixture FROM PUBLIC;
        GRANT CONNECT ON DATABASE events_fixture TO trassir_mcp;
        REVOKE ALL ON SCHEMA public FROM PUBLIC;
        CREATE SCHEMA trassir_analytics;
        CREATE TABLE public.source_events (
            server_id text, event_id text, event_time_us bigint, event_type text, channel_guid text
        );
        INSERT INTO public.source_events VALUES
          ('fixture','a',100,'Motion Start','cam01'),
          ('fixture','b',100,'Motion Stop','cam01'),
          ('fixture','late',200,'Motion Stop','cam01'),
          ('fixture','other-channel',101,'Motion Start','cam02'),
          ('other','other-node',101,'Motion Start','cam01');
        CREATE VIEW trassir_analytics.events_v1 AS SELECT
            server_id,event_id,event_time_us,event_type,channel_guid FROM public.source_events;
        GRANT USAGE ON SCHEMA trassir_analytics TO trassir_mcp;
        GRANT SELECT ON trassir_analytics.events_v1 TO trassir_mcp;
    """, db="events_fixture")
    sql((ROOT / "migrations/004_analytics_profiles.sql").read_text())
    sql("""
        UPDATE mcp_registry.servers SET vms_build='synthetic-1' WHERE id='fixture';
        INSERT INTO mcp_registry.analytics_profiles (server_id, socket_dir, port, dbname, vms_build, enabled)
        VALUES ('fixture', :'socket', :port, 'events_fixture', 'synthetic-1', true);
        INSERT INTO mcp_registry.grants (subject_role,server_id,operation)
        SELECT 'trassir_mcp','fixture',operation FROM mcp_registry.operations
          WHERE operation LIKE 'pg_%';
        INSERT INTO mcp_registry.server_capabilities (server_id,operation,enabled)
        SELECT 'fixture',operation,true FROM mcp_registry.operations WHERE operation LIKE 'pg_%';
    """, args=("-v", f"socket={socket}", "-v", f"port={PORT}"))
    available = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
    assert ANALYTICS_OPERATIONS <= available
    view = "trassir_analytics.events_v1"
    tables = json.loads(client.tool("pg_list_tables", args)["text"])
    assert tables["tables"] == [{"name": view, "kind": "view"}]
    table = json.loads(client.tool("pg_describe_table", {**args, "table": view})["text"])
    assert [column["name"] for column in table["columns"]] == [
        "server_id", "event_id", "event_time_us", "event_type", "channel_guid",
    ]
    client.tool("pg_describe_table", {**args, "table": "public.source_events"}, expect_error=True)
    query = {"channel_guid": "cam01", "from_us": 100, "to_us": 200, "limit": 1}
    first = json.loads(client.tool("pg_query_readonly", {
        **args, "query_id": "events_by_channel", "query": query,
    })["text"])
    assert [row["event_id"] for row in first["events"]] == ["a"] and first["next_cursor"]
    second = json.loads(client.tool("pg_search_analytics", {
        **args, "module": "events", "query": {**query, "cursor": first["next_cursor"]},
    })["text"])
    assert [row["event_id"] for row in second["events"]] == ["b"] and not second["next_cursor"]
    client.tool("pg_search_analytics", {
        **args, "module": "events",
        "query": {**query, "channel_guid": "cam02", "cursor": first["next_cursor"]},
    }, expect_error=True)
    sql("UPDATE mcp_registry.servers SET vms_build='synthetic-2' WHERE id='fixture';")
    client.tool("pg_list_tables", args, expect_error=True)
    unavailable = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
    assert ANALYTICS_OPERATIONS.isdisjoint(unavailable)


def check_poll(client, fixture, sql):
    args = {"server_id": "fixture"}
    operations = {"events_poll": "/events", "lpr_events_poll": "/lpr_events",
                  "pos_events_poll": "/pos_events"}
    names = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
    assert operations.keys().isdisjoint(names)
    requests = len(fixture.paths)
    client.tool("events_poll", args, expect_error=True)
    assert len(fixture.paths) == requests
    sql("""
        INSERT INTO mcp_registry.grants (subject_role,server_id,operation)
        SELECT 'trassir_mcp','fixture',operation FROM mcp_registry.operations
            WHERE operation IN ('events_poll','lpr_events_poll','pos_events_poll');
        INSERT INTO mcp_registry.server_capabilities (server_id,operation,enabled)
        SELECT 'fixture',operation,true FROM mcp_registry.operations
            WHERE operation IN ('events_poll','lpr_events_poll','pos_events_poll');
    """)
    first = {}
    for operation, path in operations.items():
        count = fixture.paths.count(path)
        page = client.tool(operation, args)["text"]
        assert FIXTURE_PASSWORD not in page and SDK_SID not in page
        first[operation] = json.loads(page)
        assert len(first[operation]["events"]) == 1 and first[operation]["next_cursor"]
        assert fixture.paths.count(path) == count + 1
    count = fixture.paths.count("/events")
    again = json.loads(client.tool("events_poll", args)["text"])
    assert again == first["events_poll"] and fixture.paths.count("/events") == count
    next_args = {**args, "cursor": again["next_cursor"]}
    next_page = json.loads(client.tool("events_poll", next_args)["text"])
    assert not next_page["gap_possible"]
    assert next_page["events"][0]["timestamp"] != again["events"][0]["timestamp"]
    replay = json.loads(client.tool("events_poll", next_args)["text"])
    assert replay == next_page and fixture.paths.count("/events") == count + 1
    client.tool("lpr_events_poll", next_args, expect_error=True)
    later_args = {**args, "cursor": next_page["next_cursor"]}
    fixture.failing_stream_once = "/events"
    before_error = fixture.sdk_logins
    client.tool("events_poll", later_args, expect_error=True)
    assert fixture.sdk_logins == before_error
    recovered = json.loads(client.tool("events_poll", later_args)["text"])
    assert recovered["gap_possible"] and fixture.sdk_logins == before_error + 1
    poll_sids = {sid for path, sid in fixture.stream_reads if path in operations.values()}
    assert len(poll_sids) == 4


def check_devices(client, fixture, sql):
    operations = ("channel_get_settings", "ip_device_list", "ip_device_drivers")
    routes = {"/settings/channels/cam01/detectors_source_stream",
              "/settings/channels/cam02/detectors_source_stream",
              "/settings/ip_cameras/ip_camera_add/"}
    args = {"server_id": "fixture"}
    names = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
    assert names.isdisjoint(operations)
    client.tool("ip_device_drivers", args, expect_error=True)
    assert routes.isdisjoint(fixture.paths)
    sql("""
        INSERT INTO mcp_registry.grants (subject_role,server_id,operation)
        SELECT 'trassir_mcp','fixture',operation FROM mcp_registry.operations
            WHERE operation IN ('channel_get_settings','ip_device_list','ip_device_drivers');
        INSERT INTO mcp_registry.server_capabilities (server_id,operation,enabled)
        SELECT 'fixture',operation,true FROM mcp_registry.operations
            WHERE operation IN ('channel_get_settings','ip_device_list','ip_device_drivers');
    """)
    client.tool("channel_get_settings", {**args, "channel_guid": "cam01"}, expect_error=True)
    assert routes.isdisjoint(fixture.paths)
    settings = json.loads(client.tool("channel_get_settings", {**args, "channel_guid": "cam02"})["text"])
    assert settings["stream"] == "sub" and settings["value"] == 2 and "private" not in settings
    inventory = json.loads(client.tool("ip_device_list", args)["text"])
    assert inventory["count"] == 1
    assert inventory["devices"][0]["guid"] == "device01"
    assert [c["guid"] for c in inventory["devices"][0]["channels"]] == ["cam01"]
    drivers = json.loads(client.tool("ip_device_drivers", args)["text"])
    assert drivers["families"] == ["ONVIF", "RTSP"]


def check_users(client, fixture, sql):
    args = {"server_id": "fixture"}
    user = {**args, "user_id": "z-viewer"}
    requests = len(fixture.paths)
    client.tool("user_list", args, expect_error=True)
    client.tool("user_get_details", user, expect_error=True)
    assert len(fixture.paths) == requests
    sql("""
        INSERT INTO mcp_registry.grants (subject_role,server_id,operation)
        SELECT 'trassir_mcp','fixture',operation FROM mcp_registry.operations
            WHERE operation IN ('user_list','user_get_details');
        INSERT INTO mcp_registry.server_capabilities (server_id,operation,enabled)
        SELECT 'fixture',operation,true FROM mcp_registry.operations
            WHERE operation IN ('user_list','user_get_details');
    """)
    first = json.loads(client.tool("user_list", {**args, "limit": 1})["text"])
    assert first == {"users": [], "next_after":"AGroup"}
    second = json.loads(client.tool("user_list", {**args, "limit": 1, "after":first["next_after"]})["text"])
    assert second == {"users": [{"user_id":"z-viewer", "kind":"User"}], "next_after":None}
    details = json.loads(client.tool("user_get_details", user)["text"])
    assert details == {"user_id":"z-viewer", "kind":"User", "name":"Viewer", "group":"AGroup"}
    client.tool("user_get_details", {**args, "user_id":"user_add"}, expect_error=True)
    assert not any(path.endswith(("/password", "/acl", "/user_add/")) for path in fixture.paths)


def check(binary, pg_bin):
    with TemporaryDirectory(prefix="tr-mcp-", dir="/tmp") as temporary:
        tmp = Path(temporary)
        with postgres(pg_bin, tmp) as (socket, sql, stop), https_fixture(tmp) as (fixture, cert):
            # A binary with enforcement must fail closed if the new policy views are absent.
            cmd = [binary, "--socket-dir", str(socket), "--port", PORT]
            missing_policy = subprocess.run(
                cmd, cwd=tmp, env={}, input="", capture_output=True, text=True, timeout=15,
            )
            assert missing_policy.returncode != 0 and not missing_policy.stdout
            sql((ROOT / "migrations/002_profiles_policy.sql").read_text())
            # A decoy checks that the old JSON loader is never used.
            (tmp / "servers.json").write_text("{invalid")
            with TemporaryFile(mode="w+") as stderr, subprocess.Popen(
                cmd, cwd=tmp, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=stderr, text=True,
            ) as process:
                client = Stdio(process)
                try:
                    hello = client.send("initialize", {
                        "protocolVersion":"2025-11-25", "capabilities":{},
                        "clientInfo":{"name":"local-regression","version":"1"},
                    })
                    assert hello["protocolVersion"] == "2025-11-25", hello
                    client.send("notifications/initialized", {}, notify=True)
                    names = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
                    assert names == {"list_servers", "server_list", "server_reload_config"}, names
                    assert json.loads(client.tool("list_servers")["text"])["servers"] == []
                    revision = json.loads(client.tool("server_reload_config")["text"])["revision"]
                    expected_resources = {"trassir://docs/sdk-reference", "trassir://docs/python-scripting"}
                    resources = client.send("resources/list", {})["resources"]
                    assert {resource["uri"] for resource in resources} == expected_resources
                    for uri in expected_resources:
                        content = client.send("resources/read", {"uri":uri})["contents"][0]
                        assert content["text"].startswith("#")
                    expected_prompts = {"onboard_operator", "audit_server_fleet"}
                    prompts = client.send("prompts/list", {})["prompts"]
                    assert {prompt["name"] for prompt in prompts} == expected_prompts
                    for name in expected_prompts:
                        assert client.send("prompts/get", {"name":name})["messages"]
                    sql("INSERT INTO mcp_registry.servers (id,name,url,username,password,sdk_password,ca_pem) "
                        "VALUES ('fixture','Synthetic node',:'url','viewer',:'password',:'sdk',:'ca');",
                        args=("-v",f"url=https://127.0.0.1:{fixture.server_port}",
                              "-v",f"password={FIXTURE_PASSWORD}", "-v",f"sdk={SDK_PASSWORD}", "-v",f"ca={cert}"))
                    assert json.loads(client.tool("list_servers")["text"])["servers"] == []
                    sql("INSERT INTO mcp_registry.grants (subject_role,server_id,operation) "
                        "SELECT 'trassir_mcp', 'fixture', operation FROM mcp_registry.operations "
                        "WHERE default_enabled;")
                    assert json.loads(client.tool("server_reload_config")["text"])["revision"] > revision
                    names = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
                    assert names == {
                        "list_servers", "check_server_health", "get_objects", "list_channels",
                        "get_channel_info", "get_screenshot", "get_events",
                        "server_list", "server_health", "server_reload_config", "channel_list",
                        "object_tree", "channel_screenshot", "channel_batch_screenshots",
                        "fleet_health_summary", "fleet_search",
                    }, names
                    listing = client.tool("list_servers")["text"]
                    assert [s["id"] for s in json.loads(listing)["servers"]] == ["fixture"]
                    assert FIXTURE_PASSWORD not in listing and "BEGIN CERTIFICATE" not in listing
                    args = {"server_id":"fixture"}
                    health = client.tool("check_server_health", args)
                    assert "channels_online" in health["text"], health
                    assert client.tool("server_health", args)["text"] == health["text"]
                    image = client.tool("get_screenshot", {**args,"channel_guid":"cam02"})
                    assert image["type"] == "image" and image["mimeType"] == "image/jpeg"
                    assert base64.b64decode(image["data"], validate=True) == JPEG
                    assert fixture.paths == [
                        "/login", "/health", "/health", "/channels", "/screenshot",
                    ], fixture.paths
                    channels = json.loads(client.tool("list_channels", args)["text"])
                    assert channels["count"] == 3, channels
                    assert json.loads(client.tool("channel_list", args)["text"]) == channels
                    ambiguous = {**args, "channel_guid":"cam01"}
                    client.tool("get_channel_info", ambiguous, expect_error=True)
                    selected = client.tool("get_channel_info", {**ambiguous, "source_server_guid":"remote01"})
                    assert json.loads(selected["text"])["name"] == "Remote channel", selected
                    events = json.loads(client.tool("get_events", {**args,"event_type":"Motion Start"})["text"])
                    assert [event["type"] for event in events] == ["Motion Start"], events
                    objects = json.loads(client.tool("get_objects", args)["text"])
                    assert [entry["guid"] for entry in objects] == ["cam01", "device01"], objects
                    assert fixture.paths.count("/login") == 2, fixture.paths
                    tree = json.loads(client.tool("object_tree", args)["text"])
                    assert [node["guid"] for node in tree["nodes"]] == ["device01", "cam01"], tree
                    summary = json.loads(client.tool("fleet_health_summary")["text"])
                    assert summary["reachable"] == 1 and summary["unavailable"] == 0
                    assert summary["servers"][0]["health"] == HEALTH
                    client.tool("channel_screenshot", ambiguous, expect_error=True)
                    client.tool("get_screenshot", ambiguous, expect_error=True)
                    good_capture = {**args,"channel_guid":"cam02"}
                    image = client.tool("channel_screenshot", good_capture)
                    assert base64.b64decode(image["data"], validate=True) == JPEG
                    batch = client.send("tools/call", {"name":"channel_batch_screenshots",
                        "arguments":{"items":[ambiguous,good_capture]}})
                    assert not batch.get("isError")
                    outcomes = json.loads(batch["content"][0]["text"])["items"]
                    assert [item["status"] for item in outcomes] == ["error", "ok"]
                    assert base64.b64decode(batch["content"][outcomes[1]["content_index"]]["data"]) == JPEG
                    external = run([sys.executable, ROOT / "examples/python/sdk_health.py",
                                    "--binary", binary, "--server-id", "fixture",
                                    "--socket-dir", socket, "--port", PORT])
                    assert json.loads(external.stdout)["channels_online"] == HEALTH["channels_online"]
                    setting_args = {**args, "field":"db_connected"}
                    requests_to_vms = len(fixture.paths)
                    client.tool("settings_get", setting_args, expect_error=True)
                    sql("INSERT INTO mcp_registry.grants (subject_role,server_id,operation) "
                        "VALUES ('trassir_mcp','fixture','settings_get');")
                    client.tool("settings_get", setting_args, expect_error=True)
                    assert len(fixture.paths) == requests_to_vms
                    sql("INSERT INTO mcp_registry.server_capabilities (server_id,operation,enabled) "
                        "VALUES ('fixture','settings_get',true);")
                    assert "settings_get" in {
                        tool["name"] for tool in client.send("tools/list", {})["tools"]
                    }
                    setting = json.loads(client.tool("settings_get", setting_args)["text"])
                    assert setting == {"directory":"health/","name":"db_connected",
                                       "type":"integer","value":1}
                    check_users(client, fixture, sql)
                    check_devices(client, fixture, sql)
                    check_poll(client, fixture, sql)
                    check_analytics(client, sql, socket)
                    for failed_status in (500, 200):
                        fixture.health_failure = (failed_status, {"success":"0","error_code":FIXTURE_PASSWORD})
                        rejection = client.tool("check_server_health", args, expect_error=True)
                        assert FIXTURE_PASSWORD not in rejection["text"] and FIXTURE_SID not in rejection["text"]
                    fixture.health_failure = None
                    sql("DELETE FROM mcp_registry.grants WHERE "
                        "server_id='fixture' AND operation IN ('list_channels','get_channel_info','get_screenshot'); "
                        "INSERT INTO mcp_registry.grants "
                        "(subject_role, server_id, operation, source_server_guid, resource_guid) VALUES "
                        "('trassir_mcp','fixture','list_channels','remote01','cam01'),"
                        "('trassir_mcp','fixture','get_channel_info','remote01','cam01');")
                    remote_only = json.loads(client.tool("channel_list", args)["text"])
                    assert remote_only["count"] == 1
                    assert remote_only["channels"][0]["server_guid"] == "remote01"
                    search = json.loads(client.tool("fleet_search", {"query":"cam01"})["text"])
                    assert [match["channel"]["server_guid"] for match in search["matches"]] == ["remote01"]
                    calls = len(fixture.paths)
                    client.tool("get_channel_info", good_capture, expect_error=True)
                    client.tool("get_screenshot", good_capture, expect_error=True)
                    client.tool("channel_screenshot", good_capture, expect_error=True)
                    assert len(fixture.paths) == calls
                    names = {tool["name"] for tool in client.send("tools/list", {})["tools"]}
                    assert {"get_screenshot", "channel_screenshot", "channel_batch_screenshots"}.isdisjoint(names)
                    sql("INSERT INTO mcp_registry.servers (id,name,url,username,password) "
                        "VALUES ('untrusted','Untrusted node',:'url','viewer',:'password'); "
                        "INSERT INTO mcp_registry.grants (subject_role,server_id,operation) "
                        "VALUES ('trassir_mcp','untrusted','check_server_health');",
                        args=("-v",f"url=https://127.0.0.1:{fixture.server_port}",
                              "-v",f"password={FIXTURE_PASSWORD}"))
                    summary = json.loads(client.tool("fleet_health_summary")["text"])
                    assert summary["reachable"] == 1 and summary["unavailable"] == 1, summary
                    sql("DELETE FROM mcp_registry.servers WHERE id='untrusted';")
                    requests_to_vms = len(fixture.paths)
                    # A registry change revalidates TLS on the next call. The mock
                    # receives no application data when its root is no longer trusted.
                    sql("UPDATE mcp_registry.servers SET ca_pem=NULL WHERE id='fixture';")
                    client.tool("check_server_health", args, expect_error=True)
                    assert len(fixture.paths) == requests_to_vms
                    sql("UPDATE mcp_registry.servers SET enabled=false WHERE id='fixture';")
                    client.tool("get_screenshot", {**args, "channel_guid":"cam01"}, expect_error=True)
                    assert len(fixture.paths) == requests_to_vms
                    rows = sql("SELECT count(*) FROM mcp_registry.enabled_servers;", args=("-A", "-t"), role=ROLE)
                    assert rows.stdout.strip() == "0"
                    assert json.loads(client.tool("list_servers")["text"])["servers"] == []
                    stop()
                    client.tool("list_servers", expect_error=True)
                    process.stdin.close()
                    assert process.wait(timeout=5) == 0
                    stderr.seek(0)
                    logs = stderr.read()
                    assert all(secret not in logs for secret in (FIXTURE_PASSWORD, FIXTURE_SID, SDK_PASSWORD, SDK_SID))
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            failed = subprocess.run(cmd, cwd=tmp, env={}, input="", capture_output=True, text=True, timeout=15)
            assert failed.returncode != 0 and not failed.stdout
            print("OK: 29 MCP tools, 2 resources and 2 prompts, remote scope and live revocation, "
                  "partial fleet and JPEG batch, Python client, event cursors and PostgreSQL history, "
                  "fail closed without registry; temporary PostgreSQL cluster stopped.")


def check_rbac_http_admin_telegram_openapi(binary, pg_bin):
    with TemporaryDirectory(prefix="tr-rbac-", dir="/tmp") as temporary:
        tmp = Path(temporary)
        with postgres(pg_bin, tmp, admin_role=True) as (socket_dir, sql, _), https_fixture(tmp) as (fixture, cert):
            for mig in (
                "002_profiles_policy.sql",
                "004_analytics_profiles.sql",
                "005_admin.sql",
                "006_user_management.sql",
                "007_group_management.sql",
                "008_full_capabilities.sql",
                "009_user_audit.sql",
                "010_tokens_admin_telegram.sql",
                "011_config_backup_and_vms_tools.sql",
                "012_poll_cache_and_scheduler.sql",
            ):
                sql((ROOT / "migrations" / mig).read_text())

            with sockets.socket() as s1, sockets.socket() as s2:
                s1.bind(("127.0.0.1", 0))
                s2.bind(("127.0.0.1", 0))
                admin_port = s1.getsockname()[1]
                mcp_port = s2.getsockname()[1]

            admin_origin = f"http://127.0.0.1:{admin_port}"
            db_args = ["--socket-dir", str(socket_dir), "--port", PORT]

            run([
                binary, "admin", "user", *db_args,
                "--username", "alice", "--password", "StrongPassword123!",
                "--display-name", "Алиса Админ", "--role", "superadmin",
            ], env={})

            def http_req(port, method, path, payload=None, *, token=None, extra=None):
                headers = {} if extra is None else dict(extra)
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                if payload is not None:
                    headers["Content-Type"] = "application/json"
                conn = HTTPConnection("127.0.0.1", port, timeout=30)
                try:
                    conn.request(method, path, json.dumps(payload) if payload is not None else None, headers)
                    resp = conn.getresponse()
                    return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
                finally:
                    conn.close()

            admin_proc = subprocess.Popen(
                [binary, "admin", "serve", *db_args, "--listen", f"127.0.0.1:{admin_port}", "--origin", admin_origin],
                cwd=tmp, env={}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            mcp_proc = subprocess.Popen(
                [binary, "serve", *db_args, "--listen", f"127.0.0.1:{mcp_port}"],
                cwd=tmp, env={}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                for name, p, proc in (("admin", admin_port, admin_proc), ("mcp", mcp_port, mcp_proc)):
                    for _ in range(50):
                        if proc.poll() is not None:
                            raise AssertionError(f"{name} exited early ({proc.returncode}): {proc.stderr.read()}")
                        try:
                            http_req(p, "GET", "/" if p == admin_port else "/healthz")
                            break
                        except ConnectionRefusedError:
                            time.sleep(0.1)
                    else:
                        raise AssertionError(f"service {name} on port {p} did not start")

                # Login as superadmin alice
                st, _, body = http_req(admin_port, "POST", "/api/auth/login", {"username": "alice", "password": "StrongPassword123!"})
                assert st == 200, (st, body)
                adm_tok = json.loads(body)["token"]
                assert adm_tok.startswith("adm_")

                # Create viewer bob and verify RBAC read-only restriction in Admin API
                st, _, _ = http_req(admin_port, "POST", "/api/admin-users", {
                    "username": "bob", "display_name": "Боб", "role": "viewer", "password": "ViewerPassword123!"
                }, token=adm_tok)
                assert st == 201
                st, _, body = http_req(admin_port, "POST", "/api/auth/login", {"username": "bob", "password": "ViewerPassword123!"})
                assert st == 200
                viewer_tok = json.loads(body)["token"]
                st, _, _ = http_req(admin_port, "POST", "/api/tokens", {
                    "name": "denied", "all_servers": True, "all_operations": True
                }, token=viewer_tok)
                assert st == 403

                # Add 2 servers via superadmin alice
                for sid in ("demo1", "demo2"):
                    st, _, _ = http_req(admin_port, "POST", "/api/servers", {
                        "id": sid, "name": f"Node {sid}", "url": f"https://127.0.0.1:{fixture.server_port}",
                        "username": "viewer", "password": FIXTURE_PASSWORD, "sdk_password": SDK_PASSWORD,
                        "ca_pem": cert, "enabled": True, "read_only": False, "screenshot_profile": "dssl_query",
                        "operations": ["list_servers", "check_server_health", "get_objects"],
                    }, token=adm_tok)
                    assert st == 201

                # Create scoped MCP token: only demo1 + list_servers + check_server_health
                st, _, body = http_req(admin_port, "POST", "/api/tokens", {
                    "name": "Оператор КПП", "description": "Только health demo1", "read_only": True,
                    "all_servers": False, "allowed_servers": ["demo1"],
                    "all_operations": False, "allowed_operations": ["list_servers", "check_server_health"],
                }, token=adm_tok)
                assert st == 201, (st, body)
                tok_res = json.loads(body)
                mcp_tok = tok_res["token"]
                assert mcp_tok.startswith("tmcp_")

                # Configure Telegram & rule -> topic 77
                st, _, _ = http_req(admin_port, "PUT", "/api/telegram", {
                    "enabled": False, "bot_token": "12345:TESTTOKEN", "default_chat_id": "-100123",
                    "default_thread_id": 10, "notify_on_success": True, "notify_on_denied": True,
                    "notify_on_error": True, "notify_vms_events": False,
                }, token=adm_tok)
                assert st == 200
                st, _, body = http_req(admin_port, "POST", "/api/telegram/rules", {
                    "name": "Пользователи -> топик 77", "match_kind": "category",
                    "categories": ["users"], "thread_id": 77,
                }, token=adm_tok)
                assert st == 201
                rule_id = json.loads(body)["id"]

                # Check Russian OpenAPI on both Admin & MCP HTTP servers
                st, _, body = http_req(admin_port, "GET", "/api/openapi.json", token=adm_tok)
                assert st == 200
                admin_oa = json.loads(body)
                assert admin_oa["openapi"] == "3.1.0" and "/api/tokens" in admin_oa["paths"]

                st, _, body = http_req(mcp_port, "GET", "/openapi.json", token=mcp_tok)
                assert st == 200
                mcp_oa = json.loads(body)
                assert "/tools/server_health" in mcp_oa["paths"]
                assert "/tools/get_objects" not in mcp_oa["paths"]

                # Check HTTP /mcp auth + Streamable HTTP initialize + tools/list + tools/call
                st, _, _ = http_req(mcp_port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert st == 401
                mcp_headers = {"Accept": "application/json, text/event-stream"}
                st, hdrs, body = http_req(mcp_port, "POST", "/mcp", {
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "py-test", "version": "1"}},
                }, token=mcp_tok, extra=mcp_headers)
                assert st == 200, (st, body)
                sid_hdr = hdrs.get("mcp-session-id")
                if sid_hdr:
                    mcp_headers["Mcp-Session-Id"] = sid_hdr
                http_req(mcp_port, "POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=mcp_tok, extra=mcp_headers)

                st, _, body = http_req(mcp_port, "POST", "/mcp", {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}
                }, token=mcp_tok, extra=mcp_headers)
                assert st == 200, (st, body)
                text_body = body.decode()
                if "data:" in text_body:
                    json_lines = [line[5:].strip() for line in text_body.splitlines() if line.startswith("data:") and line[5:].strip()]
                    msg_list = json.loads(json_lines[-1])
                else:
                    msg_list = json.loads(text_body)
                http_tools = {t["name"] for t in msg_list["result"]["tools"]}
                assert {"list_servers", "server_list", "server_health", "check_server_health", "fleet_health_summary"} <= http_tools
                assert "get_objects" not in http_tools

                # Check OpenAPI REST endpoints /tools/*
                st, _, body = http_req(mcp_port, "POST", "/tools/server_health", {"server_id": "demo1"}, token=mcp_tok)
                assert st == 200, (st, body)
                assert json.loads(body)["data"] == HEALTH
                st, _, _ = http_req(mcp_port, "POST", "/tools/server_health", {"server_id": "demo2"}, token=mcp_tok)
                assert st == 403
                st, _, _ = http_req(mcp_port, "POST", "/tools/get_objects", {"server_id": "demo1"}, token=mcp_tok)
                assert st == 403

                # Verify stdio --token respects exact same token permissions
                stdio_proc = subprocess.Popen(
                    [binary, *db_args, "--token", mcp_tok],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={},
                )
                try:
                    sc = Stdio(stdio_proc)
                    sc.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "stdio-tok", "version": "1"}})
                    sc.send("notifications/initialized", {}, notify=True)
                    stdio_tools = {t["name"] for t in sc.send("tools/list", {})["tools"]}
                    assert "check_server_health" in stdio_tools and "get_objects" not in stdio_tools
                    sr = sc.send("tools/call", {"name": "server_health", "arguments": {"server_id": "demo1"}})
                    assert not sr.get("isError") and json.loads(sr["content"][0]["text"]) == HEALTH
                    stdio_proc.stdin.close()
                    assert stdio_proc.wait(timeout=5) == 0
                finally:
                    if stdio_proc.poll() is None:
                        stdio_proc.kill()

                # Verify config backup & import API (RBAC, export with/without secrets, dry_run, merge, replace, CLI)
                assert http_req(admin_port, "GET", "/api/config/export", token=viewer_tok)[0] == 403
                st, _, body = http_req(admin_port, "GET", "/api/config/export?include_secrets=false", token=adm_tok)
                assert st == 200, (st, body)
                redacted_bundle = json.loads(body)
                assert redacted_bundle["format"] == "trassir_mcp.config.v1" and not redacted_bundle["includes_secrets"]
                assert all(s.get("password") is None for s in redacted_bundle["servers"])
                assert redacted_bundle["telegram"]["settings"].get("bot_token") is None

                st, _, body = http_req(admin_port, "GET", "/api/config/export?include_secrets=true", token=adm_tok)
                assert st == 200, (st, body)
                full_bundle = json.loads(body)
                assert full_bundle["includes_secrets"] and len(full_bundle["servers"]) == 2
                assert full_bundle["servers"][0]["password"] == FIXTURE_PASSWORD
                assert full_bundle["telegram"]["settings"]["bot_token"] == "12345:TESTTOKEN"

                # Replace import dry_run then real replace import -> verify mcp_tok still authenticates!
                st, _, body = http_req(admin_port, "POST", "/api/config/import", {
                    "mode": "replace", "dry_run": True, "recreate_missing_tokens": False, "bundle": full_bundle
                }, token=adm_tok)
                assert st == 200 and json.loads(body)["dry_run"] is True, (st, body)

                st, _, body = http_req(admin_port, "POST", "/api/config/import", {
                    "mode": "replace", "dry_run": False, "recreate_missing_tokens": False, "bundle": full_bundle
                }, token=adm_tok)
                assert st == 200, (st, body)
                imp_res = json.loads(body)
                assert imp_res["servers_created"] == 2 and imp_res["tokens_created"] == 1 and imp_res["telegram_rules_created"] == 1
                assert http_req(mcp_port, "POST", "/tools/server_health", {"server_id": "demo1"}, token=mcp_tok)[0] == 200

                # Test recreate_missing_tokens on redacted bundle -> issues new working tmcp_ token
                redacted_for_recreate = json.loads(json.dumps(full_bundle))
                redacted_for_recreate["mcp_tokens"][0]["name"] = "Перевыпущенный токен"
                redacted_for_recreate["mcp_tokens"][0]["id"] = None
                redacted_for_recreate["mcp_tokens"][0].pop("token_digest_hex", None)
                st, _, body = http_req(admin_port, "POST", "/api/config/import", {
                    "mode": "merge", "dry_run": False, "recreate_missing_tokens": True, "bundle": redacted_for_recreate
                }, token=adm_tok)
                assert st == 200, (st, body)
                recreated_res = json.loads(body)
                assert len(recreated_res["created_tokens"]) == 1
                recreated_tok = recreated_res["created_tokens"][0]["token"]
                assert recreated_tok.startswith("tmcp_")
                assert http_req(mcp_port, "POST", "/tools/server_health", {"server_id": "demo1"}, token=recreated_tok)[0] == 200

                # Verify CLI admin export & admin import roundtrip
                backup_path = tmp / "cli_backup.json"
                run([binary, "admin", "export", *db_args, "--include-secrets", "--out", str(backup_path)], env={})
                assert json.loads(backup_path.read_text())["format"] == "trassir_mcp.config.v1"
                cli_imp = run([binary, "admin", "import", *db_args, "--mode", "merge", "--dry-run", "--in", str(backup_path)], env={})
                assert json.loads(cli_imp.stdout)["dry_run"] is True

                # Verify settings_export & settings_import (VMS backup/restore) via HTTP REST /tools/*
                st, _, _ = http_req(admin_port, "PATCH", "/api/servers/demo1", {
                    "id": "demo1", "name": "Node demo1", "url": f"https://127.0.0.1:{fixture.server_port}",
                    "username": "viewer", "enabled": True, "read_only": False, "screenshot_profile": "dssl_query",
                    "operations": ["list_servers", "check_server_health", "settings_read", "settings_export", "settings_import"],
                }, token=adm_tok)
                assert st == 200
                st, _, body = http_req(admin_port, "POST", "/api/tokens", {
                    "name": "Админ конфигурации", "read_only": False, "all_servers": False,
                    "allowed_servers": ["demo1"], "all_operations": False,
                    "allowed_operations": ["list_servers", "settings_read", "settings_export", "settings_import"],
                }, token=adm_tok)
                assert st == 201
                cfg_tok = json.loads(body)["token"]
                st, _, body = http_req(mcp_port, "POST", "/tools/settings_export", {
                    "server_id": "demo1", "sections": ["webserver"],
                    "include_channels": False, "include_ip_devices": False, "include_scripts": False,
                }, token=cfg_tok)
                assert st == 200, (st, body)
                vms_snap = json.loads(body)["data"]
                assert vms_snap["format"] == "trassir_vms.config.v1"
                assert vms_snap["settings"]["webserver"]["http_port"] == "8080"
                assert "api_secret" in vms_snap["redacted_keys_by_section"]["webserver"]
                assert vms_snap["license_summary"]["license_id"] == "FIXTUREKEY1"

                # Modify port in snapshot + include blocked license section, test dry_run then real import
                vms_snap["settings"]["webserver"]["http_port"] = 8088
                vms_snap["settings"]["license"] = {"blind_mode": 1}
                st, _, body = http_req(mcp_port, "POST", "/tools/settings_import", {
                    "server_id": "demo1", "config": vms_snap, "dry_run": True
                }, token=cfg_tok)
                assert st == 200, (st, body)
                dry_vms = json.loads(body)["data"]
                assert dry_vms["dry_run"] is True and dry_vms["updated_count"] == 1 and fixture.webserver_port == 8080

                st, _, body = http_req(mcp_port, "POST", "/tools/settings_import", {
                    "server_id": "demo1", "config": vms_snap, "dry_run": False
                }, token=cfg_tok)
                assert st == 200, (st, body)
                real_vms = json.loads(body)["data"]
                assert real_vms["updated_count"] == 1 and fixture.webserver_port == 8088
                assert any(s.get("path") == "license" for s in real_vms["skipped"])

                # Verify Scheduler API, Two-Tier Poll Cache, Cache Bypass, Trigger Invalidation, & Backups
                assert "/api/scheduler/jobs" in admin_oa["paths"]
                st, _, body = http_req(admin_port, "GET", "/api/scheduler/jobs", token=viewer_tok)
                assert st == 200, (st, body)
                sched_res = json.loads(body)
                assert sched_res["schema_ready"] is True and len(sched_res["jobs"]) == 6
                jobs_by_slug = {j["slug"]: j for j in sched_res["jobs"] if j.get("slug")}
                assert {
                    "fleet-health-watch",
                    "camera-inventory-diff",
                    "vms-events-watcher",
                    "trassir-vms-config-backup",
                    "mcp-registry-maintenance",
                    "vms-user-security-audit",
                } <= set(jobs_by_slug)

                # Viewer cannot create or run scheduler jobs
                assert http_req(admin_port, "POST", "/api/scheduler/jobs", {
                    "name": "Viewer denied", "action_kind": "fleet_health_watch",
                    "schedule_kind": "interval", "interval_secs": 60
                }, token=viewer_tok)[0] == 403
                assert http_req(
                    admin_port, "POST", f"/api/scheduler/jobs/{jobs_by_slug['fleet-health-watch']['id']}/run", {}, token=viewer_tok
                )[0] == 403

                # Enable poll/search tools on demo1 + token cache_tok
                st, _, _ = http_req(admin_port, "PATCH", "/api/servers/demo1", {
                    "id": "demo1", "name": "Node demo1", "url": f"https://127.0.0.1:{fixture.server_port}",
                    "username": "viewer", "enabled": True, "read_only": False, "screenshot_profile": "dssl_query",
                    "operations": [
                        "list_servers", "check_server_health", "list_channels",
                        "get_objects", "settings_read", "settings_export",
                    ],
                }, token=adm_tok)
                assert st == 200
                st, _, body = http_req(admin_port, "POST", "/api/tokens", {
                    "name": "Оператор кэша", "read_only": True, "all_servers": False,
                    "allowed_servers": ["demo1"], "all_operations": False,
                    "allowed_operations": [
                        "list_servers", "check_server_health", "list_channels", "get_objects",
                    ],
                }, token=adm_tok)
                assert st == 201
                cache_tok = json.loads(body)["token"]

                def trigger_job(slug):
                    jid = jobs_by_slug[slug]["id"]
                    for _ in range(8):
                        status_code, _, raw = http_req(
                            admin_port, "POST", f"/api/scheduler/jobs/{jid}/run", {}, token=adm_tok
                        )
                        if status_code == 409:
                            time.sleep(0.4)
                            continue
                        assert status_code == 200, (slug, status_code, raw)
                        return json.loads(raw)
                    raise AssertionError(f"job {slug} stayed 409 locked")

                # Restrict backup & diff jobs to demo1 so demo1 has clean cached entries without sleeping per server
                for slug in ("fleet-health-watch", "camera-inventory-diff", "trassir-vms-config-backup"):
                    j = jobs_by_slug[slug]
                    st, _, b = http_req(admin_port, "PATCH", f"/api/scheduler/jobs/{j['id']}", {
                        "name": j["name"], "description": j["description"], "action_kind": j["action_kind"],
                        "enabled": j["enabled"], "schedule_kind": j["schedule_kind"],
                        "interval_secs": j["interval_secs"], "cron_expr": j["cron_expr"],
                        "tz_offset_mins": j["tz_offset_mins"], "server_ids": ["demo1"],
                        "params": j["params"], "cooldown_secs": j["cooldown_secs"],
                        "timeout_secs": j["timeout_secs"], "notify_telegram": False,
                    }, token=adm_tok)
                    assert st == 200, (slug, st, b)

                res_health = trigger_job("fleet-health-watch")
                assert res_health["status"] == "ok", res_health
                res_inv = trigger_job("camera-inventory-diff")
                assert res_inv["status"] == "ok", res_inv

                # GET /api/servers includes populated poll_status
                st, _, body = http_req(admin_port, "GET", "/api/servers", token=adm_tok)
                assert st == 200
                demo1_summary = next(s for s in json.loads(body)["servers"] if s["id"] == "demo1")
                assert demo1_summary["poll_status"]["health_ok"] is True
                assert demo1_summary["poll_status"]["channels_count"] == 3
                assert demo1_summary["poll_status"]["objects_count"] == 2

                # Read via MCP /tools/* must be served from PG server_poll_cache with ZERO extra HTTP hits!
                hits_before_cache_reads = len(fixture.paths)
                for tool_name, t_args in (
                    ("fleet_health_summary", {"server_ids": ["demo1"]}),
                    ("fleet_search", {"query": "Second"}),
                    ("list_channels", {"server_id": "demo1"}),
                    ("get_objects", {"server_id": "demo1"}),
                ):
                    st, _, body = http_req(mcp_port, "POST", f"/tools/{tool_name}", t_args, token=cache_tok)
                    assert st == 200, (tool_name, st, body)
                assert len(fixture.paths) == hits_before_cache_reads, (
                    "Expected zero VMS hits when server_poll_cache is fresh!",
                    fixture.paths[hits_before_cache_reads:],
                )

                # fresh=true and Cache-Control: no-cache bypass both caches and hit /channels directly!
                st, _, _ = http_req(mcp_port, "POST", "/tools/list_channels", {"server_id": "demo1", "fresh": True}, token=cache_tok)
                assert st == 200 and "/channels" in fixture.paths[hits_before_cache_reads:]
                hits_after_fresh = len(fixture.paths)
                st, _, _ = http_req(
                    mcp_port, "POST", "/tools/list_channels", {"server_id": "demo1"},
                    token=cache_tok, extra={"Cache-Control": "no-cache"},
                )
                assert st == 200 and "/channels" in fixture.paths[hits_after_fresh:]

                # PostgreSQL invalidation trigger clears server_poll_cache when server config changes!
                st, _, _ = http_req(admin_port, "PATCH", "/api/servers/demo1", {
                    "id": "demo1", "name": "Node demo1", "url": f"https://127.0.0.1:{fixture.server_port}",
                    "username": "viewer", "enabled": True, "read_only": False, "screenshot_profile": "legacy_path",
                    "operations": [
                        "list_servers", "check_server_health", "list_channels",
                        "get_objects", "settings_read", "settings_export",
                    ],
                }, token=adm_tok)
                assert st == 200
                poll_rows = sql(
                    "SELECT count(*) FROM mcp_registry.server_poll_cache WHERE server_id='demo1';",
                    args=("-At",), role=ROLE,
                )
                assert poll_rows.stdout.strip() == "0"

                # Verify VMS config backup & Registry maintenance snapshots
                res_vms_bk = trigger_job("trassir-vms-config-backup")
                assert res_vms_bk["status"] == "ok", res_vms_bk
                res_reg_bk = trigger_job("mcp-registry-maintenance")
                assert res_reg_bk["status"] == "ok", res_reg_bk

                st, _, body = http_req(admin_port, "GET", "/api/scheduler/snapshots/vms?server_id=demo1", token=adm_tok)
                assert st == 200
                vms_snaps = json.loads(body)["snapshots"]
                assert len(vms_snaps) >= 1
                st, _, body = http_req(admin_port, "GET", f"/api/scheduler/snapshots/vms/{vms_snaps[0]['id']}", token=adm_tok)
                assert st == 200 and json.loads(body)["format"] == "trassir_vms.config.v1"

                st, _, body = http_req(admin_port, "GET", "/api/scheduler/snapshots/registry", token=adm_tok)
                assert st == 200
                reg_snaps = json.loads(body)["snapshots"]
                assert len(reg_snaps) >= 1
                st, _, body = http_req(admin_port, "GET", f"/api/scheduler/snapshots/registry/{reg_snaps[0]['id']}", token=adm_tok)
                reg_bundle = json.loads(body)
                assert st == 200 and reg_bundle["format"] == "trassir_mcp.config.v1" and reg_bundle["includes_secrets"] is False

                # Custom job CRUD & built-in deletion guard
                assert http_req(
                    admin_port, "DELETE", f"/api/scheduler/jobs/{jobs_by_slug['fleet-health-watch']['id']}", token=adm_tok
                )[0] == 400
                st, _, body = http_req(admin_port, "POST", "/api/scheduler/jobs", {
                    "name": "Custom Daily Backup", "action_kind": "trassir_vms_config_backup",
                    "enabled": False, "schedule_kind": "cron", "cron_expr": "15 4 * * *",
                    "tz_offset_mins": 180, "server_ids": ["demo1"], "params": {"keep_versions": 7},
                }, token=adm_tok)
                assert st == 201, (st, body)
                custom_jid = json.loads(body)["id"]
                assert http_req(admin_port, "DELETE", f"/api/scheduler/jobs/{custom_jid}", token=adm_tok)[0] == 200
                st, _, body = http_req(admin_port, "GET", "/api/scheduler/runs?limit=20", token=adm_tok)
                assert st == 200 and len(json.loads(body)["runs"]) >= 4

                # Audit log & logout revocation check
                st, _, body = http_req(admin_port, "GET", "/api/audit", token=adm_tok)
                assert st == 200 and len(json.loads(body)["events"]) >= 4
                assert http_req(admin_port, "POST", "/api/auth/logout", {}, token=adm_tok)[0] == 200
                assert http_req(admin_port, "GET", "/api/servers", token=adm_tok)[0] == 401
            finally:
                for p in (admin_proc, mcp_proc):
                    p.terminate()
                    p.wait(timeout=5)
    print("OK: admin users, RBAC MCP tokens, HTTP /mcp + stdio --token, Telegram rules, and Russian OpenAPI 3.1.0.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/trassir_mcp")
    parser.add_argument("--pg-bin", type=Path, help="Directory containing initdb, pg_ctl and psql")
    opts = parser.parse_args()
    if opts.pg_bin is None:
        pg_config = shutil.which("pg_config")
        if pg_config:
            opts.pg_bin = Path(run([pg_config, "--bindir"]).stdout.strip())
        else:
            opts.pg_bin = Path("/opt/homebrew/opt/postgresql@16/bin")
    check_migrations(opts.pg_bin.resolve())
    check_admin(opts.binary.resolve(), opts.pg_bin.resolve())
    check(opts.binary.resolve(), opts.pg_bin.resolve())
    check_rbac_http_admin_telegram_openapi(opts.binary.resolve(), opts.pg_bin.resolve())
