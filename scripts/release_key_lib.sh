# Functions for scripts/release_key.sh and scripts/sign_release.sh. They need bash and OpenSSL 3.
# The key stays inside shell variables and pipes. No command line and no file contains it.
case $(openssl version) in
  "OpenSSL 3"* | "OpenSSL 4"*) ;;
  *) echo "OpenSSL 3 or newer is necessary, not $(openssl version)" >&2; exit 1 ;;
esac

# Four letters that change with every letter of the key.
check_of() { printf %s "$1" | openssl dgst -sha256 -r | cut -c 1-4; }

# The private key as PKCS#8. RFC 8410 defines the first 16 bytes.
private_key() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p; }

# Read the key from the terminal without showing it, and compare its check value.
read_key() {
  local text
  read -rsp "$1" text </dev/tty
  echo >/dev/tty
  text=$(printf %s "$text" | tr -d ' ' | tr 'A-F' 'a-f')
  [[ $text =~ ^[0-9a-f]{68}$ ]] || { echo "the key has 17 groups of 4 letters from 0-9 and a-f" >&2; return 1; }
  [ "$(check_of "${text:0:64}")" = "${text:64}" ] || { echo "a letter of the key is wrong" >&2; return 1; }
  printf %s "${text:0:64}"
}
