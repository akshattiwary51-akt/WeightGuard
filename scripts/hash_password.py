from getpass import getpass
import hashlib, secrets

password=getpass('Password to hash: ')
if len(password)<14:
    raise SystemExit('Use at least 14 characters.')
salt=secrets.token_bytes(16)
digest=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
print('scrypt$16384$8$1$'+salt.hex()+'$'+digest.hex())
