import socket
import struct
import os
import threading
import time
import io
from datetime import datetime
from flask import Flask, send_file, render_template, jsonify
from PIL import Image

# ============================================================
# CONFIGURAÇÕES
# ============================================================
TCP_HOST = "0.0.0.0"
TCP_PORT = 12345
HTTP_PORT = 8080
SAVE_DIR = "imagens_recebidas"

os.makedirs(SAVE_DIR, exist_ok=True)

# Estado global
last_image = {
    "path": None,
    "filename": None,
    "timestamp": None,
    "size": 0,
    "id": 0,
    "total_received": 0,
    "last_error": None,
    "resolution": "—"
}
lock = threading.Lock()

app = Flask(__name__)

# ============================================================
# CRC16 (igual ao firmware RAK4631)
# ============================================================
def calc_crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xA001) if (crc & 1) else (crc >> 1)
    return crc

# ============================================================
# EXTRATOR JPEG DO .BIN  (mesma lógica do Colab)
# ============================================================
def extract_jpeg(data: bytes):
    """
    O payload recebido é o arquivo .bin do COSMIC.
    Procura FF D8 (início JPEG) e FF D9 (fim JPEG).
    Retorna (jpeg_bytes, info_msg) ou (None, erro).
    """
    inicio = data.find(b'\xFF\xD8')
    fim = data.rfind(b'\xFF\xD9')

    if inicio == -1:
        return None, "Marcador JPEG FF D8 nao encontrado no payload"
    if fim == -1:
        return None, "Marcador JPEG FF D9 nao encontrado no payload"
    if fim <= inicio:
        return None, "Estrutura JPEG invalida: fim antes do inicio"

    jpeg = data[inicio : fim + 2]  # +2 para incluir FF D9
    header_size = inicio
    trailer_size = len(data) - (fim + 2)
    info = f"JPEG extraido: {len(jpeg)} bytes (header .bin: {header_size}, lixo final: {trailer_size})"
    return jpeg, info

def validate_jpeg(jpeg_data: bytes):
    """Usa PIL para verificar se o JPEG é válido e retorna resolução."""
    try:
        img = Image.open(io.BytesIO(jpeg_data))
        img.verify()  # Força verificação
        # Reabre para pegar metadados (verify fecha o stream)
        img = Image.open(io.BytesIO(jpeg_data))
        return True, f"{img.width}x{img.height}"
    except Exception as e:
        return False, str(e)

# ============================================================
# TCP RECEIVER
# ============================================================
def handle_tcp_client(conn, addr):
    print(f"[TCP] Conexao de {addr}")
    buffer = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk

            while len(buffer) >= 7:
                idx = buffer.find(b'\xAA\x55\xA1')
                if idx == -1:
                    buffer = buffer[-2:]
                    break

                if len(buffer) < idx + 7:
                    break

                image_id = struct.unpack("<H", buffer[idx+3:idx+5])[0]
                data_size = struct.unpack("<H", buffer[idx+5:idx+7])[0]
                total_pkt = 7 + data_size + 2

                if len(buffer) < idx + total_pkt:
                    break

                payload = buffer[idx+7:idx+7+data_size]
                rcv_crc = struct.unpack("<H", buffer[idx+7+data_size:idx+total_pkt])[0]
                calc_crc = calc_crc16(payload)
                buffer = buffer[idx+total_pkt:]

                if rcv_crc != calc_crc:
                    print(f"[!] CRC invalido da imagem ID {image_id}")
                    with lock:
                        last_image["last_error"] = f"CRC invalido ID {image_id}"
                    continue

                # === EXTRAIR JPEG DO .BIN ===
                jpeg_data, info = extract_jpeg(payload)

                if jpeg_data is None:
                    print(f"[!] Imagem ID {image_id}: {info}")
                    # Salva bin cru para debug
                    debug_name = f"debug_id{image_id}_{datetime.now().strftime('%H%M%S')}.bin"
                    debug_path = os.path.join(SAVE_DIR, debug_name)
                    with open(debug_path, "wb") as f:
                        f.write(payload)
                    print(f"    [DEBUG] Bin salvo em {debug_name}")
                    with lock:
                        last_image["last_error"] = info
                    continue

                # Valida com PIL
                is_valid, resolution = validate_jpeg(jpeg_data)
                if not is_valid:
                    print(f"[!] PIL rejeitou o JPEG ID {image_id}: {resolution}")
                    with lock:
                        last_image["last_error"] = f"JPEG invalido (PIL): {resolution}"
                    continue

                print(f"[OK] Imagem ID {image_id} | {info} | Res: {resolution}")

                # Salva JPEG extraido
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"img_{image_id}_{timestamp}.jpg"
                filepath = os.path.join(SAVE_DIR, filename)

                with open(filepath, "wb") as f:
                    f.write(jpeg_data)

                with lock:
                    last_image["path"] = filepath
                    last_image["filename"] = filename
                    last_image["timestamp"] = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
                    last_image["size"] = len(jpeg_data)
                    last_image["id"] = image_id
                    last_image["total_received"] += 1
                    last_image["last_error"] = None
                    last_image["resolution"] = resolution

                # ACK
                try:
                    conn.sendall(b'OK\n')
                except:
                    pass

    except Exception as e:
        print(f"[!] Erro TCP com {addr}: {e}")
    finally:
        conn.close()
        print(f"[-] TCP Desconectado {addr}")

def tcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TCP_HOST, TCP_PORT))
    s.listen(5)
    print(f"[*] TCP Server ouvindo em {TCP_HOST}:{TCP_PORT}")

    while True:
        conn, addr = s.accept()
        t = threading.Thread(target=handle_tcp_client, args=(conn, addr), daemon=True)
        t.start()

# ============================================================
# HTTP SERVER — Flask
# ============================================================
@app.route("/")
def index():
    with lock:
        has_image = last_image["path"] is not None and os.path.exists(last_image["path"])
        ctx = {
            "tcp_port": TCP_PORT,
            "http_port": HTTP_PORT,
            "image_id": last_image["id"] if has_image else "—",
            "timestamp": last_image["timestamp"] if has_image else "—",
            "size": f"{last_image['size']} bytes" if has_image else "—",
            "resolution": last_image.get("resolution", "—") if has_image else "—",
            "total": last_image["total_received"],
            "has_image": has_image,
            "filename": last_image["filename"] if has_image else "",
            "last_error": last_image["last_error"],
            "cache_bust": int(time.time())
        }
    return render_template("index.html", **ctx)

@app.route("/last_image")
def last_image_route():
    with lock:
        path = last_image["path"]
    if path and os.path.exists(path):
        return send_file(path, mimetype='image/jpeg')
    return "Nenhuma imagem disponivel", 404

@app.route("/api/status")
def api_status():
    with lock:
        return jsonify({
            "id": last_image["id"],
            "timestamp": last_image["timestamp"],
            "size": last_image["size"],
            "total_received": last_image["total_received"],
            "filename": last_image["filename"],
            "resolution": last_image.get("resolution", "—"),
            "last_error": last_image["last_error"]
        })

# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    tcp_thread = threading.Thread(target=tcp_server, daemon=True)
    tcp_thread.start()

    print(f"[*] HTTP Server iniciando em http://0.0.0.0:{HTTP_PORT}")
    print(f"[*] Acesse no navegador: http://<IP_DA_MAQUINA>:{HTTP_PORT}")
    print(f"[*] Pasta de imagens: {os.path.abspath(SAVE_DIR)}")

    app.run(host="0.0.0.0", port=HTTP_PORT, debug=False, threaded=True)
