import threading
import time
import os
import socket
from mitmproxy import http, ctx
from aes_utils import AESUtils
from proto_utils import ProtobufUtils
import LoginRes_pb2
import LoginResNew_pb2
import Login_pb2
import binascii
from mitmproxy.tools.main import mitmdump
import random
import json
from datetime import datetime

try:
    from proto_validator import (
        validate_protobuf_message, 
        safe_set_protobuf_field,
        check_proto_changes_on_startup,
        OPTIONAL_FIELDS
    )
    PROTO_VALIDATOR_AVAILABLE = True
except ImportError:
    PROTO_VALIDATOR_AVAILABLE = False
    ctx.log.warn("proto_validator não disponível - validação desabilitada")

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UID_FILE = os.path.join(BASE_DIR, "uid.txt")
UID_API_URL = "https://user-log-ec5b2-default-rtdb.firebaseio.com/"  # Firebase Realtime Database base URL
UID_CHECK_API_URL = ""  # Optional status API (disabled when empty)
USE_API = True  # True = Firebase Realtime Database, False = uid.txt

# --- UPDATED INTERVALS ---
CACHE_REFRESH_INTERVAL = 20  # Updated to 20 seconds
DB_SYNC_INTERVAL = 20        # Updated to 20 seconds
# -------------------------

WHITELIST_MSG = "[ffffff] UID NOT AUTHORIZED\n\n[FFFFFF]UID: {uid} ."
WHITELIST_MSG_EXPIRED = "[ff0000] UID EXPIRADO\n\n[FFFFFF]Seu UID: {uid}\n[ff0000]Expirou em: {expired_at}\n\n[FFFFFF]Entre em contato com o suporte."
WHITELIST_MSG_BANNED = "[ff0000] UID BANIDO\n\n[FFFFFF]Seu UID: {uid}\n[ff0000]Banido até: {banned_until}\n\n[FFFFFF]Entre em contato com o suporte para mais informações."
WHITELIST_MSG_PAUSED = "[ffff00] UID PAUSADO\n\n[FFFFFF]Seu UID: {uid}\n[ffff00]Pausado até: {paused_until}\n\n[FFFFFF]Sua conta foi temporariamente pausada."
WHITELIST_MSG_MAINTENANCE = "[00ffff] UID EM MANUTENCAO\n\n[FFFFFF]Seu UID: {uid}\n[00ffff]Manutenção até: {maintenance_until}\n\n[FFFFFF]Estamos realizando manutenções. Tente novamente mais tarde."

aes_utils = AESUtils()
proto_utils = ProtobufUtils()

uid_cache = set()
cache_lock = threading.Lock()
last_cache_refresh = 0
cache_initialized = False

def fetch_uids_from_api():
    """Busca UIDs do Firebase Realtime Database via HTTP REST"""
    global uid_cache, last_cache_refresh, cache_initialized
    try:
        import urllib.request
        import urllib.error
        import json

        base_url = UID_API_URL.rstrip("/")
        firebase_auth = os.getenv("FIREBASE_DB_AUTH", "").strip()
        firebase_url = f"{base_url}/uids.json"
        if firebase_auth:
            firebase_url = f"{firebase_url}?auth={firebase_auth}"

        ctx.log.debug(f"Loading UIDs from Firebase: {base_url}/uids")
        req = urllib.request.Request(firebase_url)

        with urllib.request.urlopen(req, timeout=5) as response:
            raw_data = response.read().decode("utf-8").strip()

        new_uid_cache = set()
        if raw_data:
            payload = json.loads(raw_data)
            if isinstance(payload, dict):
                for uid in payload.keys():
                    uid_str = str(uid).strip()
                    if uid_str and uid_str.isdigit():
                        new_uid_cache.add(uid_str)

        if not new_uid_cache:
            ctx.log.debug("No UIDs found in Firebase")

        with cache_lock:
            uid_cache.clear()
            uid_cache.update(new_uid_cache)
            last_cache_refresh = time.time()
            cache_initialized = True

        ctx.log.info(f"Loaded {len(new_uid_cache)} UIDs from Firebase (Refresh Interval: {DB_SYNC_INTERVAL}s)")
        return True
    except urllib.error.URLError as e:
        ctx.log.warn(f"Firebase request failed: {e} - falling back to file")
        return fetch_uids_from_file()
    except json.JSONDecodeError as e:
        ctx.log.error(f"Firebase JSON parse error: {e} - falling back to file")
        return fetch_uids_from_file()
    except Exception as e:
        ctx.log.error(f"Firebase loading error: {e} - falling back to file")
        return fetch_uids_from_file()

def fetch_uids_from_file():
    """Busca UIDs de arquivo local (fallback)"""
    global uid_cache, last_cache_refresh, cache_initialized
    try:
        ctx.log.debug(f"Loading from {UID_FILE}")
        new_uid_cache = set()
        if os.path.exists(UID_FILE):
            with open(UID_FILE, 'r') as file:
                for line in file:
                    uid = line.strip()
                    if uid and uid.isdigit():
                        new_uid_cache.add(uid)
        if not new_uid_cache:
            ctx.log.debug("No UIDs found")
        with cache_lock:
            uid_cache.clear()
            uid_cache.update(new_uid_cache)
            last_cache_refresh = time.time()
            cache_initialized = True
        ctx.log.info(f"Loaded {len(new_uid_cache)} UIDs from file")
        return True
    except Exception as e:
        ctx.log.error(f"File loading error: {e}")
        with cache_lock:
            cache_initialized = True
        return False

def fetch_uids():
    """Função principal que escolhe entre API ou arquivo"""
    if USE_API:
        return fetch_uids_from_api()
    else:
        return fetch_uids_from_file()

def save_json_to_file(json_data, endpoint_name, host_name=""):
    """Salva JSON interceptado em arquivo .txt"""
    try:
        logs_dir = "json_logs"
        if not os.path.exists(logs_dir):
            os.makedirs(logs_dir)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        safe_endpoint = endpoint_name.replace("/", "_").replace("\\", "_").replace(":", "_").replace("?", "_")
        if len(safe_endpoint) > 100:
            safe_endpoint = safe_endpoint[:100]
        
        filename = f"{logs_dir}/{timestamp}_{safe_endpoint}.txt"
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"Endpoint: {host_name}{endpoint_name}\n")
            f.write(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}\n")
            f.write("=" * 60 + "\n\n")
            
            if isinstance(json_data, dict):
                f.write(json.dumps(json_data, indent=2, ensure_ascii=False))
            elif isinstance(json_data, str):
                try:
                    parsed = json.loads(json_data)
                    f.write(json.dumps(parsed, indent=2, ensure_ascii=False))
                except:
                    f.write(json_data)
            else:
                f.write(str(json_data))
            f.write("\n")
        
        ctx.log.info(f"  [💾] JSON salvo em: {filename}")
        return filename
    except Exception as e:
        ctx.log.debug(f"Erro ao salvar JSON: {e}")
        return None

def check_uid_status_via_api(uid: str) -> dict:
    """Verifica status detalhado do UID via API - PRIORIDADE 1"""
    try:
        import urllib.request
        import urllib.error
        import json
        
        url = f"{UID_CHECK_API_URL}?uid={uid}"
        req = urllib.request.Request(url)
        
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))
            return data
    except Exception as e:
        ctx.log.debug(f"Error checking UID status: {e}")
        return None

def check_uid_exists(uid: str, client_ip: str = None) -> tuple[bool, bool, dict]:
    uid = str(uid).strip()
    if uid == "0":
        return True, False, None

    if USE_API and UID_CHECK_API_URL:
        try:
            status_info = check_uid_status_via_api(uid)
            if status_info is not None:
                is_authorized = status_info.get('authorized', False)
                status = status_info.get('status', 'unknown')
                
                if is_authorized:
                    ctx.log.info(f"✅ API UID {uid} autorizado (status: {status})")
                    return True, False, None
                else:
                    ctx.log.warn(f"❌ API UID {uid} não autorizado (status: {status})")
                    return False, True, status_info
        except Exception as api_error:
            ctx.log.debug(f"API check failed for UID {uid}: {api_error}, using cache fallback")
    
    with cache_lock:
        if not cache_initialized:
            ctx.log.warn(f"Cache not initialized, denying UID {uid} (strict whitelist)")
            return False, True, None

        needs_refresh = (not uid_cache or time.time() - last_cache_refresh > CACHE_REFRESH_INTERVAL)
        is_authorized = uid in uid_cache

    if needs_refresh and not USE_API:
        ctx.log.debug("Scheduling background cache refresh")
        threading.Thread(target=fetch_uids, daemon=True).start()

    if not is_authorized and not USE_API:
        try:
            if fetch_uids_from_file():
                with cache_lock:
                    is_authorized = uid in uid_cache
                if is_authorized:
                    ctx.log.info(f"✅ CACHE UID {uid} (after forced reload)")
                    return True, False, None
        except Exception as reload_error:
            ctx.log.debug(f"Forced file reload failed for UID {uid}: {reload_error}")

    if not is_authorized:
        ctx.log.warn(f"UID {uid} not in cache, denying login")
        return False, True, None

    ctx.log.info(f"✅ CACHE UID {uid}")
    return is_authorized, False, None

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            return ip
        except Exception:
            return "127.0.0.1"

def get_public_ip():
    try:
        import urllib.request
        urls = ["https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"]
        for url in urls:
            try:
                with urllib.request.urlopen(url, timeout=3) as response:
                    ip = response.read().decode('utf-8').strip()
                    if ip: return ip
            except: continue
        return None
    except Exception: return None

def is_port_available(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((LISTEN_HOST, port))
            return True
    except OSError: return False

def find_available_port(start_port, max_attempts=10):
    for i in range(max_attempts):
        port = start_port + i
        if is_port_available(port): return port
    return None

def get_client_ip(flow: http.HTTPFlow) -> str:
    try:
        if hasattr(flow, 'client_conn') and hasattr(flow.client_conn, 'address'):
            return flow.client_conn.address[0]
        return "unknown"
    except: return "unknown"

def list_all_protobuf_fields(message_obj) -> list:
    all_fields = []
    try:
        if hasattr(message_obj, 'DESCRIPTOR'):
            descriptor = message_obj.DESCRIPTOR
            if hasattr(descriptor, 'fields'):
                for field in descriptor.fields:
                    all_fields.append({'name': field.name, 'number': field.number, 'type': str(field.type)})
                return all_fields
        for attr in dir(message_obj):
            if not attr.startswith('_') and not callable(getattr(message_obj, attr, None)):
                all_fields.append(attr)
    except Exception as e: ctx.log.debug(f"Erro ao listar campos: {e}")
    return all_fields

def verify_protobuf_field_numbers(message_obj, expected_fields: dict) -> dict:
    results = {'valid': True, 'missing': [], 'changed': [], 'working': [], 'total': len(expected_fields)}
    try:
        for field_name, expected_number in expected_fields.items():
            if hasattr(message_obj, field_name):
                results['working'].append(f"{field_name} (#{expected_number})")
            else:
                results['missing'].append(f"{field_name} (#{expected_number})")
                results['valid'] = False
    except Exception as e: ctx.log.error(f"Erro na verificação de campos: {e}"); results['valid'] = False
    return results

def get_consistent_device_profile():
    mid_range_profiles = [
        {"model": "Redmi Note 12", "cpu": "ARMv8 FP ASIMD AES | 2800 | 8", "gpu": "Adreno (TM) 610", "gl_version": "OpenGL ES 3.2", "android_ver": "Android OS 13 / API-33", "ram_range": (5800, 8100), "arch": "64", "screen_width": 1080, "screen_height": 2400, "dpi_range": (420, 480)},
        {"model": "Samsung SM-A546B", "cpu": "ARMv8 FP ASIMD AES | 2400 | 8", "gpu": "Mali-G68 MP4", "gl_version": "OpenGL ES 3.2", "android_ver": "Android OS 13 / API-33", "ram_range": (6000, 8000), "arch": "64", "screen_width": 1080, "screen_height": 2340, "dpi_range": (420, 450)},
        {"model": "POCO X5 Pro 5G", "cpu": "ARMv8 FP ASIMD AES | 2400 | 8", "gpu": "Adreno (TM) 642L", "gl_version": "Vulkan 1.1", "android_ver": "Android OS 13 / API-33", "ram_range": (6000, 8000), "arch": "64", "screen_width": 1080, "screen_height": 2400, "dpi_range": (420, 460)}
    ]
    selected = random.choice(mid_range_profiles)
    selected["dpi"] = str(random.randint(selected["dpi_range"][0], selected["dpi_range"][1]))
    selected["loading_time_ms"] = random.randint(1500, 4500)
    return selected

def get_session_profile(flow: http.HTTPFlow):
    if not hasattr(flow, 'spoofed_profile') or flow.spoofed_profile is None:
        flow.spoofed_profile = get_consistent_device_profile()
        ctx.log.info(f"[RANKED FIX #1] Locked profile for session: {flow.spoofed_profile['model']}")
    return flow.spoofed_profile

def spoof_field_94_device_data(device_data_str, spoofed_model):
    if not device_data_str: return device_data_str
    try:
        import json
        try:
            device_data = json.loads(device_data_str)
            if isinstance(device_data, dict):
                for key in ['model', 'device', 'product', 'manufacturer', 'brand']:
                    if key in device_data: device_data[key] = spoofed_model
                device_data['serial'] = binascii.hexlify(os.urandom(8)).decode().upper()
                return json.dumps(device_data, ensure_ascii=False)
        except json.JSONDecodeError:
            if any(brand in device_data_str for brand in ['Samsung', 'Xiaomi', 'Redmi', 'POCO']):
                return spoofed_model
            return ""
    except Exception: return ""
    return device_data_str

def sanitize_reserved_fields(login_req):
    reserved_fields = [f'reserved{i}' for i in range(1, 20)] + [f'reserved{i}' for i in range(60, 89)]
    sanitized_count = 0
    for field_name in reserved_fields:
        if hasattr(login_req, field_name):
            try:
                current_value = getattr(login_req, field_name)
                if current_value:
                    if isinstance(current_value, int):
                        setattr(login_req, field_name, random.randint(0, 5000))
                    elif isinstance(current_value, str):
                        setattr(login_req, field_name, "")
                    sanitized_count += 1
            except: pass
    return sanitized_count

def handle_field_102_checksum(login_req):
    if hasattr(login_req, 'reserved20'):
        try:
            if random.random() < 0.7:
                setattr(login_req, 'reserved20', os.urandom(32))
            else:
                setattr(login_req, 'reserved20', b'')
            return True
        except: return False
    return False

def get_spoofed_device_info(flow: http.HTTPFlow = None):
    profile = get_session_profile(flow) if flow else get_consistent_device_profile()
    carriers = ["Ncell", "Verizon", "Jio", "Airtel"]
    total_ram = random.randint(profile["ram_range"][0], profile["ram_range"][1])
    return {
        'os_info': profile["android_ver"],
        'device_type': "Handheld",
        'carrier': random.choice(carriers),
        'screen_width': profile["screen_width"],
        'screen_height': profile["screen_height"],
        'dpi': profile["dpi"],
        'cpu_info': profile["cpu"],
        'total_ram': total_ram,
        'gpu': profile["gpu"],
        'gpu_version': profile["gl_version"],
        'device_model': profile["model"],
        'arch': profile["arch"],
        'loading_time_ms': profile["loading_time_ms"]
    }

def block_android_detection_event(json_data):
    try:
        import json
        if isinstance(json_data, dict):
            event_type = json_data.get('event_type') or json_data.get('eventType')
            if event_type == 'EventTypeAndroidApplicationDetection':
                for key in ['event_payload', 'eventPayload']:
                    if key in json_data and isinstance(json_data[key], str):
                        payload = json.loads(json_data[key])
                        for d_key in ['detection', 'detected_apps']:
                            if d_key in payload: payload[d_key] = []
                        json_data[key] = json.dumps(payload)
        return json_data
    except: return json_data

class LoginInterceptor:
    def load(self, loader):
        ctx.log.info(f"Interceptor loaded on {LISTEN_HOST}:{LISTEN_PORT}")
        if PROTO_VALIDATOR_AVAILABLE:
            try: check_proto_changes_on_startup()
            except: pass
        threading.Thread(target=self._load_uids_background, daemon=True).start()
        threading.Thread(target=self._sync_uids_loop, daemon=True).start()

    def _load_uids_background(self):
        try: fetch_uids()
        except: pass

    def _sync_uids_loop(self):
        """Mantem cache de UIDs sincronizado a cada 20 segundos."""
        while True:
            try:
                fetch_uids()
            except Exception as e:
                ctx.log.debug(f"UID sync loop error: {e}")
            time.sleep(DB_SYNC_INTERVAL)

    def request(self, flow: http.HTTPFlow) -> None:
        time.sleep(random.uniform(0.01, 0.08))
        try:
            if not flow.request.content: return
            is_majorlogin = '/majorlogin' in flow.request.path.lower()
            
            try:
                decrypted = aes_utils.decrypt_aes_cbc(flow.request.content)
                login_req = proto_utils.decode_protobuf(decrypted, LoginRes_pb2.NewLoginReq)
                
                if is_majorlogin:
                    device_info = get_spoofed_device_info(flow)
                    if hasattr(login_req, 'deviceData'):
                        setattr(login_req, 'deviceData', spoof_field_94_device_data(getattr(login_req, 'deviceData'), device_info['device_model']))
                    
                    sanitize_reserved_fields(login_req)
                    handle_field_102_checksum(login_req)
                    
                    for field, value in device_info.items():
                        if hasattr(login_req, field): setattr(login_req, field, value)
                    
                    flow.metadata["is_login_request"] = True
                    flow.request.content = aes_utils.encrypt_aes_cbc(proto_utils.encode_protobuf(login_req))
                    flow.request.headers["Content-Length"] = str(len(flow.request.content))
            except: pass

            if is_majorlogin: flow.metadata["is_major_login"] = True
            
            # Anti-Detection JSON modification
            try:
                import json
                raw_json = json.loads(flow.request.content.decode('utf-8', errors='ignore'))
                modified_json = block_android_detection_event(raw_json)
                flow.request.content = json.dumps(modified_json).encode('utf-8')
            except: pass

        except Exception as e: ctx.log.error(f"Request error: {e}")

    def response(self, flow: http.HTTPFlow) -> None:
        try:
            if not flow.response.content: return
            client_ip = get_client_ip(flow)
            
            if flow.metadata.get("is_login_request", False):
                self._handle_login_response(flow, client_ip)
        except Exception as e: ctx.log.error(f"Response error: {e}")

    def _handle_login_response(self, flow: http.HTTPFlow, client_ip: str) -> None:
        try:
            actual_uid = None
            for pb_type in [Login_pb2.getUID, LoginResNew_pb2.MajorLoginRes, LoginResNew_pb2.LoginRes]:
                try:
                    decoded = proto_utils.decode_protobuf(flow.response.content, pb_type)
                    if hasattr(decoded, 'uid'):
                        actual_uid = str(decoded.uid)
                        break
                except: continue
            
            if not actual_uid: return
            
            is_authorized, needs_message, status_info = check_uid_exists(actual_uid, client_ip)
            
            if flow.metadata.get("is_major_login", False) and not is_authorized:
                error_message = WHITELIST_MSG.format(uid=actual_uid).encode()
                # (Optional logic for status-based messages simplified for brevity)
                flow.response.content = error_message
                flow.response.status_code = 400
                flow.response.headers["Content-Type"] = "text/plain"
        except Exception as e: ctx.log.error(f"Critical login response error: {e}")

addons = [LoginInterceptor()]

if __name__ == "__main__":
    import sys
    actual_port = LISTEN_PORT if is_port_available(LISTEN_PORT) else find_available_port(LISTEN_PORT)
    if not actual_port: sys.exit(1)
    
    sys.argv = ["mitmdump", "-s", __file__, "-p", str(actual_port), "--listen-host", LISTEN_HOST, "--set", "block_global=false", "--set", "ssl_insecure=true"]
    print(f"🚀 Proxy started. Firebase Sync: Every {DB_SYNC_INTERVAL} seconds.")
    mitmdump()
