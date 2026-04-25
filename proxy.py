import socket
from rdp_socket import RDPSocket

# The port the web browser will connect to (Standard TCP)
# We use 8000 because port 80 often requires administrator/root privileges
PROXY_HOST = '127.0.0.1'
PROXY_PORT = 8000 

# The port your custom RDP Server is listening on (Custom UDP)
RDP_SERVER_HOST = '127.0.0.1'
RDP_SERVER_PORT = 8080 

def run_proxy():
    # 1. Set up the standard TCP socket to listen for the web browser
    tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_server.bind((PROXY_HOST, PROXY_PORT))
    tcp_server.listen(5)
    
    print(f"[Proxy] Ready! Open your browser and go to: http://{PROXY_HOST}:{PROXY_PORT}")
    print(f"[Proxy] Forwarding traffic to RDP Server at {RDP_SERVER_HOST}:{RDP_SERVER_PORT}\n")

    while True:
        try:
            # 2. Accept the connection from the web browser
            client_tcp_sock, addr = tcp_server.accept()
            print(f"[Proxy] Accepted TCP connection from Browser at {addr}")

            # Read the HTTP request from the browser
            request_data = client_tcp_sock.recv(4096)
            if not request_data:
                client_tcp_sock.close()
                continue
            
            print("[Proxy] Received request from browser. Forwarding to RDP Server...")

            # 3. Create an RDP Client to talk to your custom server
            rdp_client = RDPSocket()
            
            try:
                # Connect via your custom 3-way handshake over UDP
                rdp_client.connect((RDP_SERVER_HOST, RDP_SERVER_PORT))
                
                # Forward the browser's exact raw byte request over RDP
                rdp_client.send(request_data)
                
                # 4. Wait for the custom server's response over RDP
                response_data = rdp_client.recv()
                
                # Teardown the RDP connection
                rdp_client.close()
                print("[Proxy] Received response from RDP Server.")

                # 5. Send the response back to the web browser over standard TCP
                client_tcp_sock.sendall(response_data)
                print("[Proxy] Successfully forwarded response to Browser.\n")

            except Exception as rdp_err:
                print(f"[Proxy] RDP Error: {rdp_err}")
                # If the RDP server fails, send a standard HTTP 502 error to the browser
                error_response = b"HTTP/1.0 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\nRDP Server is down or unreachable."
                client_tcp_sock.sendall(error_response)
                
        except KeyboardInterrupt:
            print("\n[Proxy] Shutting down.")
            break
        except Exception as e:
            print(f"[Proxy] TCP Error: {e}")
        finally:
            # Always close the browser's TCP connection when done
            client_tcp_sock.close()

if __name__ == "__main__":
    run_proxy()