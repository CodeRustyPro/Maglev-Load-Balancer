#!/usr/bin/env python3
import socket

with socket.create_connection(('10.77.0.200', 8080), timeout=5) as sock:
    print(f'Alice source port: {sock.getsockname()[1]}', flush=True)
    print('Type messages. Keep this terminal open during controller updates.')
    while True:
        try:
            data = (input('Alice> ') + '\n').encode()
        except EOFError:
            break
        sock.sendall(data)
        received = b''
        while len(received) < len(data):
            block = sock.recv(len(data) - len(received))
            if not block:
                raise RuntimeError('Backend closed the socket')
            received += block
        assert received == data
        print('Verified echo:', received.decode().rstrip())
