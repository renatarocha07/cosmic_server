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
DEBUG_DIR = os.path.join(SAVE_DIR, "debug")

os.makedirs(SAVE_DIR, exist_ok=True)
os.makedirs(DEBUG_DIR, exist_ok=True)

# Estado global
last_image = {
    "path": None,
    "filename": None,
    "timestamp": None,
    "size": 0,
    "id": 0,
    "total_received": 0,
    "last_error": None,
    "resolution": "—",
    "debug_info": "Aguardando..."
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
# DECODIFICADOR COSMIC (Transforma 2-bits em JPEG)
# ============================================================
def extract_jpeg(data: bytes):
    """
    Decodifica o formato proprietário COSMIC gerado pelo XIAO
    e o transforma de volta em um JPEG padrão para a web.
    """
    # Verifica o cabeçalho COSM
    if len(data) < 19 or data[0:4] != b'COSM':
        return None, "Cabecalho COSMIC 'COSM' nao encontrado"

    # Extrai largura, altura e tamanho comprimido do cabeçalho
    w = struct.unpack("<H", data[5:7])[0]
    h = struct.unpack("<H", data[7:9])[0]
    comp_size = struct.unpack("<I", data[14:18])[0]

    payload = data[19:]
    
    if len(payload) < comp_size:
        return None, f"Faltando dados. Esperado {comp_size}, recebido {len(payload)}"

    # Mapa de 2-bits (0,1,2,3) para Tons de Cinza 8-bits (0 a 255)
    gray_map = {0: 0, 1: 85, 2: 170, 3: 255}
    
    pixels = bytearray(w * h)
    pixel_idx = 0

    # Decodifica byte a byte (cada byte tem 4 pixels de 2 bits)
    for byte in payload[:comp_size]:
        for i in range(4):
            if pixel_idx >= len(pixels):
                break
            # Puxa os 2 bits exatos (00, 01, 10 ou 11)
            val = (byte >> (i * 2)) & 0x03
            # Converte para a cor cinza
            pixels[pixel_idx] = gray_map[val]
            pixel_idx += 1

    try:
        # Cria a imagem em modo Grayscale ("L")
        img = Image.frombytes("L", (w, h), bytes(pixels))
        
        # Escala a imagem para 4x o tamanho (de 72x56 para 288x224) 
        # Usamos NEAREST para manter o estilo pixel art nítido
        img = img.resize((w * 4, h * 4), Image.NEAREST)

        # Salva a imagem virtualmente como JPEG na memória
        img_io = io.BytesIO()
        img.save(img_io, format='JPEG', quality=90)
        jpeg_data = img_io.getvalue()
        
        return jpeg_data, f"OK — Decodificado de COSMIC {w}x{h}"
        
    except Exception as e:
        return None, f"Erro ao renderizar imagem PIL: {e}"

def validate_jpeg(jpeg_data: bytes):
    try:
        img = Image.open(io.BytesIO(jpeg_data))
        img.verify()
        img = Image.open(io.BytesIO(jpeg_data))
        return True, f"{img.width}x{img.height}"
    except Exception as e:
        return False, str(e)

def hex_preview(data: bytes, max_len=64):
    """Retorna string com preview hex + ascii dos primeiros bytes."""
    preview = data[:max_len]
    hex_str = " ".join(f"{b:02X}" for b in preview)
    ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in preview)
    return f"HEX:  {hex_str}\nASCII: {ascii_str}"

# ============================================================
# TCP RECEIVER
# ============================================================
def handle_tcp_client(conn, addr):
    print(f"\n[TCP] Conexao de {addr}")
    buffer = b""
    packet_count = 0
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
                packet_count += 1

                print(f"\n[PACKET #{packet_count}] ID={image_id} | Payload={len(payload)} bytes | CRC recv=0x{rcv_crc:04X} calc=0x{calc_crc:04X}")

                if rcv_crc != calc_crc:
                    print(f"[!] CRC INVALIDO!")
                    with lock:
                        last_image["last_error"] = f"CRC invalido ID {image_id}"
                        last_image["debug_info"] = f"Packet {packet_count}: CRC fail"
                    continue

                print(f"[CRC] OK")
                print(f"[PAYLOAD PREVIEW — primeiros {min(64,len(payload))} bytes]\n{hex_preview(payload)}")

                # === EXTRAIR E DECODIFICAR ===
                jpeg_data, info = extract_jpeg(payload)

                # Salva o .bin recebido SEMPRE para debug
                ts = datetime.now().strftime("%H%M%S")
                debug_bin = os.path.join(DEBUG_DIR, f"recv_id{image_id}_{ts}_{len(payload)}b.bin")
                with open(debug_bin, "wb") as f:
                    f.write(payload)
                print(f"[DEBUG] .bin salvo: {debug_bin}")

                if jpeg_data is None:
                    print(f"[!] ERRO EXTRACAO: {info}")
                    with lock:
                        last_image["last_error"] = info
                        last_image["debug_info"] = f"Packet {packet_count}: {info} | {len(payload)} bytes"
                    continue

                print(f"[EXTRACAO] {info}")

                is_valid, resolution = validate_jpeg(jpeg_data)
                if not is_valid:
                    print(f"[!] PIL rejeitou: {resolution}")
                    with lock:
                        last_image["last_error"] = f"JPEG invalido: {resolution}"
                        last_image["debug_info"] = f"Packet {packet_count}: PIL reject"
                    continue

                print(f"[PIL] JPEG valido! Resolucao: {resolution}")

                # Salva JPEG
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
                    last_image["debug_info"] = f"OK — {len(payload)}b payload, {len(jpeg_data)}b JPEG"

                print(f"[SALVO] {filename}")

                try:
                    conn.sendall(b'OK\n')
                except:
                    pass

    except Exception as e:
        print(f"[!] Erro TCP com {addr}: {e}")
    finally:
        conn.close()
        print(f"[-] TCP Desconectado {addr} — {packet_count} packets processados")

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
# HTTP SERVER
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
            "debug_info": last_image.get("debug_info", "—"),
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
            "last_error": last_image["last_error"],
            "debug_info": last_image.get("debug_info", "—")
        })

# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    tcp_thread = threading.Thread(target=tcp_server, daemon=True)
    tcp_thread.start()

    print(f"[*] HTTP Server: http://0.0.0.0:{HTTP_PORT}")
    print(f"[*] Pasta imagens: {os.path.abspath(SAVE_DIR)}")
    print(f"[*] Pasta debug:   {os.path.abspath(DEBUG_DIR)}")

    app.run(host="0.0.0.0", port=HTTP_PORT, debug=False, threaded=True)
