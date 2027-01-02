import importlib.util, os, sqlite3, sys, tempfile, types
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TSUBASA_PANEL_DATA", tempfile.mkdtemp())

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m

here = os.path.dirname(os.path.abspath(__file__))
# Works both in the scratch dir (flat) and in ops/tsubasa-panel/tests/.
panel_dir = here if os.path.isfile(os.path.join(here, "panel.py")) else os.path.dirname(here)
sys.path.insert(0, panel_dir)
agent = load("agent_under_test", os.path.join(panel_dir, "agent", "agent.py") if os.path.isfile(os.path.join(panel_dir, "agent", "agent.py")) else os.path.join(here, "agent.py"))
panel = load("panel_under_test", os.path.join(panel_dir, "panel.py"))

# --- agent: validation + idempotent already-joined path ---
ok, out = agent.execute_mesh_join({"name": "bad name!", "invite": "tsubasa-join:x"})
assert not ok and "节点名非法" in out, out
ok, out = agent.execute_mesh_join({"name": "jp-google", "invite": "nope"})
# /etc/tsubasa/mesh likely absent locally -> invite format rejected
assert not ok, out

tmp = tempfile.mkdtemp()
agent.MESH_DIR = os.path.join(tmp, "mesh")
os.makedirs(agent.MESH_DIR)
open(os.path.join(agent.MESH_DIR, "key"), "w").write("k")
open(os.path.join(agent.MESH_DIR, "network"), "w").write("n")
agent.TUN_ENV = os.path.join(tmp, "tun.env")
agent.write_env_file(agent.TUN_ENV, {"TSUBASA_FLAGS": "-mode server -listen :16100", "YAMABIKO_PORT": "16100"})
agent.QUOTA_LOCK = os.path.join(tmp, "LOCKED")
open(agent.QUOTA_LOCK, "w").write("")
ok, out = agent.execute_mesh_join({"name": "jp-google", "invite": "tsubasa-join:secret"})
assert ok and "secret" not in out, out
assert "-mesh " + agent.MESH_DIR in agent.read_env_file(agent.TUN_ENV)["TSUBASA_FLAGS"]
# second run idempotent, flags not duplicated
ok, out = agent.execute_mesh_join({"name": "jp-google", "invite": "tsubasa-join:secret2"})
assert ok and agent.read_env_file(agent.TUN_ENV)["TSUBASA_FLAGS"].count("-mesh") == 1

# partial identity fails closed
agent.MESH_DIR = os.path.join(tmp, "mesh2"); os.makedirs(agent.MESH_DIR)
open(os.path.join(agent.MESH_DIR, "key"), "w").write("k")
ok, out = agent.execute_mesh_join({"name": "x1", "invite": "tsubasa-join:abc"})
assert not ok and "残缺" in out, out

# --- panel: due logic ---
conn = sqlite3.connect(":memory:"); conn.row_factory = sqlite3.Row
conn.execute("CREATE TABLE servers(id INTEGER,name TEXT,enabled INT,quota_locked INT,agent_version TEXT,last_seen TEXT)")
conn.execute("CREATE TABLE server_tasks(id INTEGER PRIMARY KEY,server_id INT,task_type TEXT,status TEXT,created_at TEXT,finished_at TEXT)")
now = panel.db.now_iso()
conn.execute("INSERT INTO servers VALUES(1,'jp-google',1,0,'2.14',?)", (now,))
conn.execute("INSERT INTO servers VALUES(2,'old-agent',1,0,'2.13',?)", (now,))
conn.execute("INSERT INTO servers VALUES(3,'de-oracle',1,0,'2.14',?)", (now,))
members = {"de-oracle"}
rows = {r["name"]: r for r in conn.execute("SELECT * FROM servers")}
assert panel._mesh_autojoin_due(conn, rows["jp-google"], members) is True
assert panel._mesh_autojoin_due(conn, rows["old-agent"], members) is False
assert panel._mesh_autojoin_due(conn, rows["de-oracle"], members) is False
conn.execute("INSERT INTO server_tasks(server_id,task_type,status,created_at) VALUES(1,'mesh_join','pending',?)", (now,))
assert panel._mesh_autojoin_due(conn, rows["jp-google"], members) is False
conn.execute("UPDATE server_tasks SET status='failed',finished_at=?", (now,))
assert panel._mesh_autojoin_due(conn, rows["jp-google"], members) is False  # 30min backoff

# sanitize row redacts invite
row = {"task_type": "mesh_join", "payload_json": '{"invite":"tsubasa-join:TOPSECRET"}', "output": "x tsubasa-join:TOPSECRET"}
d = panel.sanitize_task_row(row)
assert "TOPSECRET" not in d["payload_json"] and "TOPSECRET" not in d["output"]
print("ALL TESTS PASS")
