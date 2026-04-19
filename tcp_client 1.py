from socket import *

server_ip = "10.0.0.233"  # Change to your PC's IP
server_port = 12000

client_socket = socket(AF_INET, SOCK_STREAM)

try:
    client_socket.connect((server_ip, server_port))
    message = input("Type a message for your teammate: ")
    client_socket.send(message.encode())
    response = client_socket.recv(1024).decode()
    print(f"Server response: {response}")

except Exception as e:
    print(f"Connection error: {e}")
finally:
    client_socket.close()
