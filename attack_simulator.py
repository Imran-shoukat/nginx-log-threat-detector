import random
from datetime import datetime, timedelta
from collections import defaultdict
"""This file simulates 4 different type of attacks on ssh login attempts and returns their logs 
whether the attacks were  successful or failed."""
# 1. Server State (PID counters, valid local users, and active compromised sessions)
SERVERS = {
    "ubuntu-web-01": {"pid": 15891, "users": ["ubuntu", "deploy", "www-data"], "active_sessions": defaultdict(list)},
    "prod-db-server": {"pid": 2418, "users": ["postgres", "admin", "backup"], "active_sessions": defaultdict(list)},
    "bastion-host": {"pid": 28410, "users": ["admin", "deploy", "ops"], "active_sessions": defaultdict(list)},
    "app-worker-03": {"pid": 19645, "users": ["worker", "deploy", "ubuntu"], "active_sessions": defaultdict(list)},
    "gateway-node": {"pid": 6329, "users": ["netadmin", "ubuntu"], "active_sessions": defaultdict(list)},
}
#4 different types of attack
ATTACK_FLAGS = {
    "brute_force": False,
    "user_enum": False,
    "password_spray": False,
    "lateral_pivot": False,
}


FAILURE_TO_SUCCESS = {
    "Failed password for {user} from {ip} port {port} ssh2":
        "Accepted password for {user} from {ip} port {port} ssh2",
    "Failed publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:x89fK2mP9qL":
        "Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:x89fK2mP9qL",
}

#TODO : pass server as parameter
def get_next_pid(host: str) -> int:
    SERVERS[host]["pid"] += random.randint(2, 9)
    if SERVERS[host]["pid"] > 32768:
        SERVERS[host]["pid"] = random.randint(305, 900)
    return SERVERS[host]["pid"]


def format_log(ts: datetime, host: str, pid: int, msg: str) -> str:
    return f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{pid}]: {msg}"

#TODO : pass server as parameter
# Step 2: Failed connection function taking port, user, ip, etc.
def log_failed_connection(ts: datetime, host: str, pid: int, user: str, ip: str, port: int,
                          auth_type="password") -> str:
    is_valid = user in SERVERS[host]["users"]

    if auth_type == "publickey":
        template = "Failed publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:x89fK2mP9qL"
    elif is_valid:
        template = "Failed password for {user} from {ip} port {port} ssh2"
    else:
        template = "Failed password for invalid user {user} from {ip} port {port} ssh2"

    print(format_log(ts, host, pid, template.format(user=user, ip=ip, port=port)))
    return template


# Step 3: Attack initializer that dictates which single attack succeeds (or none)
def initialize_attacks(allow_breach: bool = True) -> dict:
    flags = {k: False for k in ATTACK_FLAGS}
    if allow_breach:
        winning_attack = random.choice(list(flags.keys()))
        flags[winning_attack] = True
    return flags

#TODO : pass server as parameter
# Step 4: Attack execution loop checking the flag instead of max-limit exit
def run_attack(attack_type: str, target_host: str, flags: dict, start_ts: datetime) -> dict | None:
    is_successful = flags[attack_type]
    ts = start_ts
    attacker_ip = "10.0.1.12" if attack_type == "lateral_pivot" else f"185.220.101.{random.randint(10, 250)}"

    # Configure attack profile
    if attack_type == "brute_force":
        candidates = ["root"] * 6
        auth_type = "password"
        step_sec = (0, 1)
    elif attack_type == "user_enum":
        candidates = ["guest", "oracle", "test", "admin", "deploy", "git"]
        auth_type = "password"
        step_sec = (1, 2)
    elif attack_type == "password_spray":
        candidates = ["admin", "ubuntu", "deploy", "postgres"]
        auth_type = "password"
        step_sec = (35, 65)  # Low and slow
    else:  # lateral_pivot
        candidates = ["root", "admin", "deploy", "postgres"]
        auth_type = "publickey"
        step_sec = (1, 3)

    pid = get_next_pid(target_host)
    port = random.randint(41000, 64000)
    breach_attempt_index = random.randint(2, len(candidates) - 1) if is_successful else -1

    for i, user in enumerate(candidates):
        ts += timedelta(seconds=random.randint(*step_sec))

        # Password spray opens a fresh connection per attempt
        if attack_type == "password_spray" and i > 0:
            print(format_log(ts, target_host, pid,
                             f"Received disconnect from {attacker_ip} port {port}:11: Bye Bye [preauth]"))
            pid = get_next_pid(target_host)
            port = random.randint(41000, 64000)

        # Step 4 Condition: If flag is True and we hit the target attempt, succeed!
        if is_successful and i == breach_attempt_index:
            valid_user = random.choice(SERVERS[target_host]["users"])
            fail_key = (
                "Failed publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:x89fK2mP9qL"
                if auth_type == "publickey"
                else "Failed password for {user} from {ip} port {port} ssh2"
            )
            success_msg = FAILURE_TO_SUCCESS[fail_key].format(user=valid_user, ip=attacker_ip, port=port)

            print(format_log(ts, target_host, pid, success_msg))
            print(format_log(ts, target_host, pid,
                             f"pam_unix(sshd:session): session opened for user {valid_user}(uid=1001) by (uid=0)"))

            # Return session details for the update function
            session_data =  {
                "host": target_host,
                "pid": pid,
                "user": valid_user,
                "ip": attacker_ip,
                "port": port,
                "login_time": ts,
                "attack_type": attack_type,
            }
            update_server_state(session_data)
            return


        # Otherwise log failure
        log_failed_connection(ts, target_host, pid, user, attacker_ip, port, auth_type)

    # Loop finished without success -> emit realistic termination message
    ts += timedelta(seconds=1)
    if attack_type == "brute_force":
        print(format_log(ts, target_host, pid,
                         f"Maximum authentication attempts exceeded for {candidates[-1]} from {attacker_ip} port {port} ssh2 [preauth]"))
    else:
        print(format_log(ts, target_host, pid,
                         f"Connection closed by authenticating user {candidates[-1]} {attacker_ip} port {port} [preauth]"))

    return None

#TODO : pass server as parameter
# Step 5: Update function to record the breached session state
def update_server_state(session_data):
    host = session_data["host"]
    pid = session_data["pid"]
    ip = session_data["ip"]
    port = session_data["port"]
    SERVERS[host]["active_sessions"][pid].extend([ip, port])

if __name__ == "__main__":
     active_flags = initialize_attacks(allow_breach=True)
     current_time = datetime.now()
     attack = random.choice(list(active_flags.keys()))
     targets = ["gateway-node", "bastion-host", "ubuntu-web-01", "prod-db-server"]
     host = random.choice(list(targets))
     run_attack(attack, host, active_flags, current_time)
