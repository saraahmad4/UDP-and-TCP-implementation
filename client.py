from rdp_socket import RDPSocket

HOST, PORT = "127.0.0.1", 8080

def test_get_success():
    print("\n--- Testing GET (200 OK) ---")
    sock = RDPSocket()
    
    # Optional: Inject faults to prove reliability to your professor
    sock.set_fault_injection(loss_prob=0.2, corrupt_prob=0.0) 
    
    sock.connect((HOST, PORT))

    # Craft HTTP 1.0 GET Request
    request = "GET /index.html HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: RDPClient/1.0\r\nAccept: text/html\r\n\r\n"
    
    print("[Client] Sending GET request...")
    sock.send(request.encode('utf-8'))

    response = sock.recv()
    print("[Client] Received Response:\n")
    print(response.decode('utf-8'))
    
    sock.close()

def test_get_not_found():
    print("\n--- Testing GET (404 NOT FOUND) ---")
    sock = RDPSocket()
    sock.connect((HOST, PORT))

    request = "GET /missing_file.html HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
    sock.send(request.encode('utf-8'))

    response = sock.recv()
    print("[Client] Received Response:\n")
    print(response.decode('utf-8'))
    
    sock.close()

def test_post():
    print("\n--- Testing POST (200 OK) ---")
    sock = RDPSocket()
    sock.connect((HOST, PORT))

    # Craft HTTP 1.0 POST Request with headers and body
    payload = "username=testuser&password=secretpassword"
    request = (
        "POST /login HTTP/1.0\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "\r\n"
        f"{payload}"
    )

    print("[Client] Sending POST request...")
    sock.send(request.encode('utf-8'))

    response = sock.recv()
    print("[Client] Received Response:\n")
    print(response.decode('utf-8'))
    
    sock.close()

if __name__ == "__main__":
    test_get_success()
    test_get_not_found()
    test_post()