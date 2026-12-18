from collections import defaultdict
import random
from enum import StrEnum
from datetime import datetime,timedelta
from attack_simulator import run_attack
class Server(StrEnum):
    WEB = "ubuntu-web-01"
    DB = "prod-db-server"
    BASTION = "bastion-host"
    WORKER = "app-worker-03"
    GATEWAY = "gateway-node"
hosts = tuple(Server)


SERVERS = {
    "ubuntu-web-01": {"pid": 15891, "users": ["ubuntu", "deploy", "www-data"], "active_sessions": defaultdict(list)},
    "prod-db-server": {"pid": 2418, "users": ["postgres", "admin", "backup"], "active_sessions": defaultdict(list)},
    "bastion-host": {"pid": 28410, "users": ["admin", "deploy", "ops"], "active_sessions": defaultdict(list)},
    "app-worker-03": {"pid": 19645, "users": ["worker", "deploy", "ubuntu"], "active_sessions": defaultdict(list)},
    "gateway-node": {"pid": 6329, "users": ["netadmin", "ubuntu"], "active_sessions": defaultdict(list)},
}

loggedin_ids= {}


def login(host,ip,port,auth_type):
    sshd = SERVERS[host]["pid"]
    get_next_pid(host)
    loggedin_ids[sshd]=host
    SERVERS[host]["active_sessions"][sshd].extend([ip, port])
    return sshd,host,ip,port



def logout(sshd:int)->list[str,int]:
    host = loggedin_ids[sshd]
    logout_id = SERVERS[host]["active_sessions"].pop(sshd)
    del loggedin_ids[sshd]
    return [host,*logout_id]


def logout_format(sshd):
    host,ip,port = logout(sshd)
    message = f"{host} sshd[{sshd}]: Received Disconnect from user {ip} port {port}: disconnected by user"
    message = message+"\n"+f"sshd[{sshd}]: pam_unix(sshd:session): session closed for user deploy\n"
    return message


def successful_login_format(host,ip,port,auth_type):
    sshd,ip,port,*_ = login(host,ip,port,auth_type)
    message = ""
    if auth_type == "password":
        message = f"{host} sshd[{sshd}]: Accepted password for deploy from {ip} port {port} ssh2"
    elif auth_type == "publickey":
        message = f"{host} sshd[{sshd}]: Accepted publickey for deploy from {ip} port {port} ssh2"
    message = message+"\n"+ f"sshd[{sshd}]: pam_unix(sshd:session): session opened for user deploy\n"
    return message


def get_next_pid(host: str) -> int:
    SERVERS[host]["pid"] += random.randint(2, 9)
    if SERVERS[host]["pid"] > 32768:
        SERVERS[host]["pid"] = random.randint(305, 900)
    return SERVERS[host]["pid"]


def generate_logs(filename="auth.log",number_of_lines: int = 20):
    start_time = datetime.now() - timedelta(days=1)

    print(f"[*] Generating {number_of_lines} realistic log lines inside '{filename}'...")
    with open(filename, "w") as f:
        for i in range(1,number_of_lines):
           timestamp = (start_time + timedelta(seconds=i * 30)).strftime("%b %e %H:%M:%S")
           host = random.choice(hosts)
           port = random.choice(range(1024, 65535))
           auth_type = random.choice(["password", "publickey"])
           f.write(timestamp+" "+successful_login_format(host,"10.0.0.5",port,auth_type))
           sshds = list(loggedin_ids.keys()) #UPDATE NEW SSH VALUE EACH TIME LOGIN IS CALLED
           sshd = random.choice(sshds)
           if i%4 == 0: #logout after each 4 logins
               f.write(timestamp+" "+logout_format(sshd))
           # elif i%6 == 0:
           # run_attack()
        print("[+] Log file generation complete.\n")


def main():
    generate_logs()

main()
