import hashlib
import secrets


def sha256_hash(message):
    return hashlib.sha256(message.encode()).hexdigest()


def is_prime(n, rounds=30):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits=512):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c


def generate_keys():
    e = 65537
    while True:
        p, q = generate_prime(), generate_prime()
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            return (e, p * q), (pow(e, -1, phi), p * q)


def sign(message, private_key):
    d, n = private_key
    return pow(int(sha256_hash(message), 16), d, n)


def verify(message, signature, public_key):
    e, n = public_key
    return pow(signature, e, n) == int(sha256_hash(message), 16)


def main():
    vehicles = {}
    public_key = private_key = signature = signed_message = None

    while True:
        print("\n1. Generate SHA-256 hash")
        print("2. Generate key pair")
        print("3. Sign a message")
        print("4. Verify signature")
        print("5. Register vehicle")
        print("6. Get vehicle details")
        print("7. Exit")
        choice = input("Enter choice: ").strip()

        if choice == "1":
            print("SHA-256:", sha256_hash(input("Enter message: ")))

        elif choice == "2":
            public_key, private_key = generate_keys()
            signature = signed_message = None
            print("Public and private key pair generated.")

        elif choice == "3":
            if not private_key:
                print("Generate a key pair first (option 2).")
                continue
            signed_message = input("Enter message to sign: ")
            signature = sign(signed_message, private_key)
            print("Message signed.")

        elif choice == "4":
            if signature is None:
                print("Generate keys and sign a message first.")
                continue
            msg = input("Enter message to verify: ")
            print("Signature is VALID." if verify(msg, signature, public_key) else "Signature is INVALID.")

        elif choice == "5":
            plate = input("Number plate: ").strip().upper()
            owner = input("Owner name: ").strip()
            model = input("Model: ").strip()
            if not (plate and owner and model):
                print("All fields are required.")
            elif plate in vehicles:
                print("Number plate already registered.")
            else:
                vehicles[plate] = (owner, model)
                print("Vehicle registered.")

        elif choice == "6":
            plate = input("Enter number plate: ").strip().upper()
            if plate in vehicles:
                print("Owner:", vehicles[plate][0])
                print("Model:", vehicles[plate][1])
            else:
                print("Vehicle not found.")

        elif choice == "7":
            break

        else:
            print("Invalid choice. Enter 1 to 7.")


main()
