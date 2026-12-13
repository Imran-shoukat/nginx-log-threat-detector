from collections import defaultdict
import random
from enum import StrEnum


class Server(StrEnum):
    WEB = "ubuntu-web-01"
    DB = "prod-db-server"
    BASTION = "bastion-host"
    WORKER = "app-worker-03"
    GATEWAY = "gateway-node"
hosts = tuple(Server)


SERVERS = {
    "ubuntu-web-01": {"pid": 15891,"active_sessions": defaultdict(list)},
    "prod-db-server": {"pid": 2418, "active_sessions": defaultdict(list)},
    "bastion-host": {"pid": 28410, "active_sessions":defaultdict(list)},
    "app-worker-03": {"pid": 19645,"active_sessions":defaultdict(list)},
    "gateway-node": {"pid": 6329, "active_sessions": defaultdict(list)},
}
loggedin_ids= {}


def login(host,ip,port,auth_type):
    sshd = SERVERS[host]["pid"]
    if auth_type == "password":
        print(f"{host} sshd[{sshd}]: Accepted password for deploy from {ip} port {port} ssh2")
    elif auth_type == "publickey":
     print(f"{host} sshd[{sshd}]: Accepted publickey for deploy from {ip} port {port} ssh2")

    print(f"sshd[{sshd}]: pam_unix(sshd:session): session opened for user deploy")
    get_next_pid(host)
    loggedin_ids[sshd]=host
    SERVERS[host]["active_sessions"][sshd].extend([ip, port])
    return sshd,host,ip,port


def logout(sshd):
    host = loggedin_ids[sshd]
    logout_id = SERVERS[host]["active_sessions"].pop(sshd)
    del loggedin_ids[sshd]
    ip,port = logout_id
    print(f"{host} sshd[{sshd}]: Received Disconnect from user {ip} port {port}: disconnected by user")
    print(f"sshd[{sshd}]: pam_unix(sshd:session): session closed for user deploy")

def get_next_pid(host: str) -> int:
    SERVERS[host]["pid"] += random.randint(2, 9)
    if SERVERS[host]["pid"] > 32768:
        SERVERS[host]["pid"] = random.randint(305, 900)
    return SERVERS[host]["pid"]

for i in range(1,40):
    host = random.choice(hosts)
    port = random.choice(range(1024, 65535))
    auth_type = random.choice(["password", "publickey"])
    login(host,"10.0.0.5",port,auth_type)
    sshds = list(loggedin_ids.keys())
    sshd = random.choice(sshds)
    if i%4 == 0:
        logout(sshd)