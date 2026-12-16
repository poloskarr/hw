import os
import secrets
import socket
import subprocess
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_server(process, port):
    for _ in range(50):
        if process.poll() is not None:
            raise RuntimeError('Server stopped')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('Server not ready')


def run(mode, port, path, expected, extra=None, host='localhost', marker=None):
    environment = os.environ.copy()
    for key in ('JWT_TOKEN', 'LOGIN_USER', 'LOGIN_PASSWORD', 'CA_FILE'):
        environment.pop(key, None)
    environment.update(extra or {})
    result = subprocess.run(['./build/client', mode, str(port), path, host], env=environment, capture_output=True, text=True, timeout=10)
    if result.returncode != expected or (marker and marker not in result.stderr):
        raise RuntimeError(result.stdout + result.stderr)
    print(mode, path, marker or 'OK')
    return result.stdout.strip()


def main():
    environment = os.environ.copy()
    environment.update(JWT_SECRET=secrets.token_hex(32), ADMIN_PASSWORD=secrets.token_hex(16), USER_PASSWORD=secrets.token_hex(16))
    plain_port, tls_port = free_port(), free_port()
    processes = []
    try:
        for mode, port in [('plain', plain_port), ('tls', tls_port)]:
            process = subprocess.Popen(['./build/server', mode, str(port)], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(process)
            wait_server(process, port)
        plain = run('plain', plain_port, '/', 0, marker='HTTP/1.1 200')
        secure = run('tls', tls_port, '/', 0, marker='Certificate: OK')
        assert plain == secure
        run('tls', tls_port, '/', 1, host='wrong.local', marker='TLS handshake failed')
        run('tls', tls_port, '/', 1, {'CA_FILE': 'certs/server.crt'}, marker='TLS handshake failed')
        run('tls', tls_port, '/admin', 2, marker='HTTP/1.1 401')
        run('tls', tls_port, '/admin', 2, {'JWT_TOKEN': 'invalid'}, marker='HTTP/1.1 401')
        run('tls', tls_port, '/login', 2, {'LOGIN_USER': 'user', 'LOGIN_PASSWORD': 'incorrect'}, marker='HTTP/1.1 401')
        for role in ('user', 'admin'):
            token = run('tls', tls_port, '/login', 0, {'LOGIN_USER': role, 'LOGIN_PASSWORD': environment[role.upper() + '_PASSWORD']}, marker='HTTP/1.1 200')
            run('tls', tls_port, '/profile', 0, {'JWT_TOKEN': token}, marker='HTTP/1.1 200')
            run('tls', tls_port, '/admin', 0 if role == 'admin' else 2, {'JWT_TOKEN': token}, marker='HTTP/1.1 200' if role == 'admin' else 'HTTP/1.1 403')
        run('plain', plain_port, '/admin', 2, marker='HTTP/1.1 403')
        print('All checks passed')
    finally:
        for process in processes:
            process.terminate()
            process.wait(timeout=5)


if __name__ == '__main__':
    main()
