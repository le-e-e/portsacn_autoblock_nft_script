import os
import time
from collections import deque

import paramiko
import requests

WAZUH_INDEXER = os.getenv("WAZUH_INDEXER")
WAZUH_USER = os.getenv("WAZUH_USER")
WAZUH_PASS = os.getenv("WAZUH_PASS")
SSH_USER = os.getenv("SSH_USER", "root")
SSH_KEY_PATH = os.getenv("SSH_KEY_PATH", os.path.expanduser("~/.ssh/id_rsa"))
SSH_PORT = int(os.getenv("SSH_PORT", "22"))

if not all([WAZUH_INDEXER, WAZUH_USER, WAZUH_PASS]):
    raise RuntimeError("WAZUH 접근 불가(환경변수 확인!)")

URL = f"{WAZUH_INDEXER}/wazuh-alerts-*/_search"
SIGNATURE_ID = "2009582"
POLL_INTERVAL = 5
QUERY_SIZE = 20
BLOCK_TTL = "1h"

processed_ids = set()
recent_ids = deque(maxlen=1000)

initialized = False


def remember_event(event_id: str) -> bool:
    global processed_ids, recent_ids

    if event_id in processed_ids:
        return False

    if len(recent_ids) == recent_ids.maxlen:
        old_id = recent_ids.popleft()
        processed_ids.discard(old_id)

    recent_ids.append(event_id)
    processed_ids.add(event_id)
    return True


def fetch_logs():
    query = {
        "size": QUERY_SIZE,
        "query": {
            "term": {
                "data.alert.signature_id": SIGNATURE_ID
            }
        },
        "sort": [
            {"@timestamp": "asc"}
        ]
    }

    response = requests.post(
        URL,
        auth=(WAZUH_USER, WAZUH_PASS),
        json=query,
        verify=False,
        timeout=10
    )
    response.raise_for_status()
    return response.json()


def block(dest_ip: str, attack_src_ip: str, ttl: str = BLOCK_TTL) -> bool:
    cmd = (
        f"nft add element inet filter portscan_block "
        f"{{ {attack_src_ip} timeout {ttl} }}"
    )

    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=dest_ip,
            port=SSH_PORT,
            username=SSH_USER,
            key_filename=SSH_KEY_PATH,
            timeout=10,
        )
        _, stdout, stderr = client.exec_command(cmd)
        exit_code = stdout.channel.recv_exit_status()
        err = stderr.read().decode().strip()
        client.close()
    except Exception as e:
        print(f"[ERROR] SSH 연결 실패 | dest={dest_ip} | {e}")
        return False

    if exit_code != 0:
        print(f"[ERROR] nft 차단 실패 | dest={dest_ip} | src={attack_src_ip} | stderr={err}")
        return False

    print(f"[INFO] 차단 성공 | dest={dest_ip} | src={attack_src_ip} | ttl={ttl}")
    return True


def process_hit(hit: dict):
    event_id = hit.get("_id")
    source = hit.get("_source", {})
    data_field = source.get("data", {})
    attack_src_ip = data_field.get("src_ip")
    dest_ip = source.get("agent", {}).get("ip")
    log_time = source.get("@timestamp")

    if not remember_event(event_id):
        return

    block(dest_ip, attack_src_ip)


def main():
    global initialized

    while True:
        try:
            data = fetch_logs()
            hits = data.get("hits", {}).get("hits", [])

            if not hits:
                print("[INFO] 조회된 로그 없음")
                time.sleep(POLL_INTERVAL)
                continue

            if not initialized:
                for hit in hits:
                    event_id = hit.get("_id")
                    if event_id:
                        remember_event(event_id)

                initialized = True
                print(f"[INFO] 초기 워밍업 완료 | 기존 로그 {len(hits)}건은 차단하지 않음")
                time.sleep(POLL_INTERVAL)
                continue

            for hit in hits:
                process_hit(hit)

        except requests.exceptions.RequestException as e:
            print(f"[ERROR] 요청 실패: {e}")

        except Exception as e:
            print(f"[ERROR] 예상치 못한 오류: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
