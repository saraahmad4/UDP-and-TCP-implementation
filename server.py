from rdp_socket import RDPSocket

def generate_http_response(status_code, content_type, body):
    """Utility to generate a properly formatted HTTP 1.0 response."""
    status_messages = {
        200: "200 OK",
        400: "400 Bad Request",
        404: "404 NOT FOUND"
    }
    status_line = f"HTTP/1.0 {status_messages.get(status_code, '500 Server Error')}\r\n"
    headers = f"Content-Type: {content_type}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    return (status_line + headers + body).encode('utf-8')

def handle_client(conn, addr):
    """Reads the request from the client and sends the appropriate HTTP response."""
    print(f"\n[Server] Handling connection from {addr}")
    
    # Receive the raw HTTP request
    raw_request = conn.recv()
    if not raw_request:
        return

    request_str = raw_request.decode('utf-8', errors='ignore')
    print(f"[Server] Received Request:\n{request_str}")

    # Split headers and body (HTTP uses \r\n\r\n to separate them)
    parts = request_str.split('\r\n\r\n', 1)
    header_section = parts[0]
    body_section = parts[1] if len(parts) > 1 else ""

    lines = header_section.split('\r\n')
    if not lines or not lines[0]:
        conn.send(generate_http_response(400, "text/plain", "Bad Request"))
        return

    # Parse the Request Line (e.g., "GET /index.html HTTP/1.0")
    request_line = lines[0].split()
    if len(request_line) < 2:
        conn.send(generate_http_response(400, "text/plain", "Bad Request"))
        return

    method, path = request_line[0], request_line[1]

    # Handle GET request
    if method == "GET":
        if path == "/" or path == "/index.html":
            body = "<html><body><h1>200 OK: RDP GET Successful!</h1><p>Welcome to the custom HTTP Server.</p></body></html>"
            response = generate_http_response(200, "text/html", body)
        else:
            body = "<html><body><h1>404 NOT FOUND</h1><p>The requested resource does not exist.</p></body></html>"
            response = generate_http_response(404, "text/html", body)
            
    # Handle POST request
    elif method == "POST":
        # In a real server, you'd parse headers to find Content-Length.
        # Here, we just echo back the body payload to prove POST works.
        body = f"<html><body><h1>200 OK: POST Received!</h1><p>Data payload: {body_section}</p></body></html>"
        response = generate_http_response(200, "text/html", body)
        
    else:
        body = "<html><body><h1>400 Bad Request</h1><p>Unsupported method.</p></body></html>"
        response = generate_http_response(400, "text/html", body)

    # Send response and close connection
    print("[Server] Sending Response...")
    conn.send(response)
    print("[Server] Closing connection.")
    conn.close()

def run_server():
    HOST, PORT = "127.0.0.1", 8080
    srv = RDPSocket()
    
    # Optional: Turn on fault injection to test Person A's reliability layer
    # srv.set_fault_injection(loss_prob=0.1, corrupt_prob=0.1)
    
    srv.bind((HOST, PORT))
    print(f"[Server] HTTP Server listening on RDP {HOST}:{PORT}...")

    while True:
        try:
            conn, addr = srv.accept()
            handle_client(conn, addr)
        except KeyboardInterrupt:
            print("\n[Server] Shutting down.")
            break
        except Exception as e:
            print(f"[Server] Error: {e}")

if __name__ == "__main__":
    run_server()