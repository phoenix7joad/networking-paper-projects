"""Key exchange and message tags.

Diffie-Hellman lets two parties agree on a secret over a link that others can read. They agree in
public on a large prime P and a number G. Each picks a private number x and sends G^x mod P. Each
then raises the other's public value to its own private number, and both get G^(xy) mod P. A
listener sees G^x and G^y but cannot compute G^(xy) from them in any practical time.

Plain Diffie-Hellman does not say who sent a public value, so a box on the link could run one
exchange with each side and sit in the middle. P4Auth closes this by authenticating the exchange.
Here every public value is sent with a tag made with a long-term key that the controller gave each
switch when it was installed, so a box without that key cannot pass off its own public value.

The secret G^(xy) is a long number with structure. A key derivation function (KDF) turns it into
a fixed-length key that looks random. Here the KDF is HMAC-SHA256 of the secret.

HMAC(key, message) is a fixed-length tag that only someone who has the key can compute. The
receiver computes it again and compares. Changing any bit of the message changes the tag, and
without the key nobody can compute the right tag for the changed message.
"""
import hashlib
import hmac
import secrets

# The 2048-bit group 14 from RFC 3526.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2
TAG_LEN = 8          # bytes of HMAC kept in each probe


def dh_keypair():
    x = secrets.randbelow(P - 2) + 1
    return x, pow(G, x, P)


def dh_shared(my_private, their_public):
    return pow(their_public, my_private, P).to_bytes(256, "big")


def kdf(shared, label):
    return hmac.new(shared, b"probeauth " + label, hashlib.sha256).digest()


def tag(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()[:TAG_LEN]


def check(key, msg, t):
    return hmac.compare_digest(tag(key, msg), t)
