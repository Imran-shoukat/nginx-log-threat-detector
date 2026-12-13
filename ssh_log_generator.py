from collections import defaultdict

import random
SERVERS = {
    "ubuntu-web-01": {"pid": 15891,"active_sessions": defaultdict(list)},
    "prod-db-server": {"pid": 2418, "active_sessions": defaultdict(list)},
    "bastion-host": {"pid": 28410, "active_sessions":defaultdict(list)},
    "app-worker-03": {"pid": 19645,"active_sessions":defaultdict(list)},
    "gateway-node": {"pid": 6329, "active_sessions": defaultdict(list)},
}
loggedin_ids= []
def login(host,ip,port,auth_type):
    sshd = SERVERS[host]["pid"]
    if auth_type == "password":
        print(f"{host} sshd[{sshd}]: Accepted password for deploy from {ip} port {port} ssh2")
    elif auth_type == "ssh":
     print(f"{host} sshd[{sshd}]: Accepted publickey for deploy from {ip} port {port} ssh2")

    print(f"sshd[{sshd}]: pam_unix(sshd:session): session opened for user deploy")
    get_next_pid(host)
    loggedin_ids.append(sshd)
    SERVERS[host]["active_sessions"][sshd].extend([ip, port])
    return sshd,host,ip,port


def logout(host):
    sshd = random.choice(loggedin_ids)
    #check whether pid exists in current hosts or not then proceed to prevent error
    if sshd in SERVERS[host]["active_sessions"]:
         logout_id = SERVERS[host]["active_sessions"].pop(sshd)
         ip,port = logout_id
         print(f"sshd[{sshd}]: Received Disconnect from user {ip} port {port}: disconnected by user")
         print(f"sshd[{sshd}]: pam_unix(sshd:session): session closed for user deploy")

def failed_login(sshd,ip,port):
    pass
def get_next_pid(host: str) -> int:
    SERVERS[host]["pid"] += random.randint(2, 9)
    if SERVERS[host]["pid"] > 32768:
        SERVERS[host]["pid"] = random.randint(305, 900)
    return SERVERS[host]["pid"]
hosts = list(SERVERS.keys())

for i in range(40):
    host = random.choice(hosts)
    port = random.choice(range(1024, 65535))
    auth_type = random.choice(["password", "ssh"])
    login(host,"10.0.0.5",port,auth_type)
    logout(host)