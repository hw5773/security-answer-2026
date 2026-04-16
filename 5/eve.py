import socket
import threading
import argparse
import logging
from etc import generate_c2i_mapper, generate_i2c_mapper

INDEX = 0.065
def brute_force(encrypted, c2i, i2c):
    l = len(encrypted)
    p = {}
    p[0] = 8.167
    p[1] = 1.492
    p[2] = 2.782
    p[3] = 4.253
    p[4] = 12.702
    p[5] = 2.228
    p[6] = 2.015
    p[7] = 6.094
    p[8] = 6.996
    p[9] = 0.153
    p[10] = 0.772
    p[11] = 4.025
    p[12] = 2.406
    p[13] = 6.749
    p[14] = 7.507
    p[15] = 1.929
    p[16] = 0.095
    p[17] = 5.987
    p[18] = 6.327
    p[19] = 9.056
    p[20] = 2.758
    p[21] = 0.978
    p[22] = 2.360
    p[23] = 0.150
    p[24] = 1.974
    p[25] = 0.074

    i = 0
    for c in p:
        i += p[c] * p[c] / 10000
    logging.info("i: {}".format(i))

    for k in range(26):
        q = {}
        for i in range(26):
            q[i] = 0
        for c in encrypted:
            q[c2i[c]] += 1
        for i in q:
            q[i] = round(q[i] / l, 3)
        i_j = 0
        for i in p:
            i_j += p[i] * q[(i + k) % 26]
        i_j /= 100
        logging.info(">>> key: {}".format(k))
        logging.debug("    q: {}".format(q))
        logging.info("    i_j: {}".format(i_j))
        if abs(i_j - INDEX) < 0.02:
            break

    decrypted = ""
    for c in encrypted:
        decrypted += i2c[(c2i[c] - k) % 26]
    logging.info("key: {}, decrypted: {}".format(k, decrypted))

def handler(alice, c2i, i2c):
    encrypted = alice.recv(1024).decode()
    logging.info("[*] Received: {}".format(encrypted))
    brute_force(encrypted, c2i, i2c)

    alice.close()

def run(addr, port, c2i, i2c):
    bob = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bob.bind((addr, port))

    bob.listen(2)
    logging.info("[*] Eve is monitoring on {}:{}".format(addr, port))

    while True:
        alice, info = bob.accept()

        logging.info("[*] Server accept the connection from {}:{}".format(info[0], info[1]))

        handle = threading.Thread(target=handler, args=(alice, c2i, i2c,))
        handle.start()

def command_line_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-a", "--addr", metavar="<eve's IP address>", help="Eve's IP address", type=str, default="0.0.0.0")
    parser.add_argument("-p", "--port", metavar="<eve's open port>", help="Eve's port", type=int, required=True)
    parser.add_argument("-l", "--log", metavar="<log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)>", help="Log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)", type=str, default="INFO")
    args = parser.parse_args()
    return args

def main():
    args = command_line_args()
    log_level = args.log
    logging.basicConfig(level=log_level)

    c2i = generate_c2i_mapper()
    i2c = generate_i2c_mapper()

    run(args.addr, args.port, c2i, i2c)

if __name__ == "__main__":
    main()
