#!/bin/sh
# CertSmith helper for Linux servers. https://github.com/CautiousCapsLock/certsmith
#
# It is installed once on a server, by its administrator, and lets CertSmith replace the certificate of
# the services that administrator has approved here, and do nothing else. CertSmith's SSH key is tied to
# this program, so it cannot open a shell; the files it may replace are listed in /etc/certsmith-ssh/services,
# which only root can write.
#
# For the administrator, as root:
#   sh certsmith-install.sh setup --key 'ssh-ed25519 AAAA... certsmith' [--from ADDRESS]
#   certsmith-install find                      what on this server looks like it uses a certificate
#   certsmith-install approve ID --type apache --cert FILE --key FILE [--chain FILE] [--unit NAME] [--port N] [--name HOST]
#   certsmith-install approve ID --type tomcat --cert FILE --key FILE [--chain FILE] ...
#   certsmith-install approve ID --type tomcat --keystore FILE --password-file FILE [--alias NAME] ...
#   certsmith-install remove ID
#   certsmith-install uninstall
#
# For CertSmith, over SSH:  list | install ID | rollback ID
set -u
LC_ALL=C
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL PATH
umask 077

VERSION=1
ROOT=""          # always empty; the tests run a copy with another value
OWNER=0          # the uid that must own every file and directory on the way to one
SELF="$ROOT/usr/local/sbin/certsmith-install"
CONF="$ROOT/etc/certsmith-ssh/services"
SUDOERS="$ROOT/etc/sudoers.d/certsmith-ssh"
RUN="$ROOT/run"
ACCOUNT=certsmith-ssh
HOMEDIR="$ROOT/home/certsmith-ssh"   # under /home, where SELinux lets sshd read a key file
MAXBYTES=262144

die() { echo "certsmith-install: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = "$OWNER" ] || die "run this as root"; }

valid_id() {
  case $1 in ''|-*|*[!a-z0-9-]*) return 1 ;; esac
  [ ${#1} -le 32 ]
}
valid_word() { case $1 in ''|-*|*[!A-Za-z0-9@._-]*) return 1 ;; esac; }
valid_port() {
  case $1 in ''|0*|*[!0-9]*) return 1 ;; esac
  [ ${#1} -le 5 ] && [ "$1" -le 65535 ]
}
# a path that is absolute and plain, so that it can be stored, compared and shown safely
valid_path() {
  case $1 in /*) ;; *) return 1 ;; esac
  case $1 in *[!A-Za-z0-9@._/+-]*|*/../*|*/..|*/./*|*//*) return 1 ;; esac
}

# owned NAME: owned by root and writable by nobody else. A link's own entry is looked at, not its target.
owned() {
  set -- $(ls -ldn -- "$1" 2>/dev/null)
  [ $# -ge 3 ] || return 1
  case $1 in ?????w*|????????w*) return 1 ;; esac
  [ "$3" = "$OWNER" ]
}

# safe_dir PATH: every directory down to PATH is a real one that only root can change. Without this, the
# account of a service that owns its directory could swap a file for a link while root writes to it.
safe_dir() {
  sd=$1
  while [ -n "$sd" ] && [ "$sd" != "$ROOT" ] && [ "$sd" != / ]; do
    [ -d "$sd" ] && [ ! -L "$sd" ] && owned "$sd" || { echo "$sd must be a real directory, owned by root and not writable by others" >&2; return 1; }
    sd=${sd%/*}
  done
  return 0
}
safe_file() {
  valid_path "$1" || { echo "$1 is not a usable path" >&2; return 1; }
  [ ! -L "$1" ] || { echo "$1 is a link: give the file it points to" >&2; return 1; }
  [ -f "$1" ] || { echo "$1 does not exist" >&2; return 1; }
  safe_dir "${1%/*}"
}

# ---- an approved service ---------------------------------------------------------------------

# load ID: read the approved service's settings. The file is read line by line, never executed.
load() {
  valid_id "$1" || die "not a service id"
  f="$CONF/$1"
  [ -f "$f" ] && [ ! -L "$f" ] || die "service $1 is not approved on this server"
  owned "$f" && safe_dir "$CONF" || die "$f can be changed by someone other than root"
  type='' cert='' key='' chain='' keystore='' pwfile='' alias='' unit='' port='' name=''
  while IFS='=' read -r k v; do
    case $k in
      type) type=$v ;; cert) cert=$v ;; key) key=$v ;; chain) chain=$v ;; keystore) keystore=$v ;;
      pwfile) pwfile=$v ;; alias) alias=$v ;; unit) unit=$v ;; port) port=$v ;; name) name=$v ;;
    esac
  done < "$f"
  check_service
}

check_service() {
  case $type in apache|tomcat) ;; *) die "type must be apache or tomcat" ;; esac
  valid_word "$unit" || die "not a service unit name"
  valid_port "$port" || die "not a port"
  [ -z "$name" ] || valid_word "$name" || die "not a host name"
  if [ -n "$keystore" ]; then
    [ "$type" = tomcat ] || die "a keystore is for tomcat only"
    [ -z "$cert$key$chain" ] || die "give a keystore or certificate files, not both"
    valid_word "$alias" || die "not a keystore alias"
    safe_file "$keystore" && safe_file "$pwfile" || exit 1
    owned "$pwfile" || die "$pwfile must be owned by root and not writable by others"
  else
    [ -n "$cert" ] && [ -n "$key" ] || die "--cert and --key are needed"
    [ "$cert" != "$key" ] && [ "$chain" != "$key" ] && [ "$chain" != "$cert" ] || die "the certificate, key and chain must be different files"
    safe_file "$cert" && safe_file "$key" || exit 1
    [ -z "$chain" ] || safe_file "$chain" || exit 1
  fi
}

files() { for x in "$cert" "$chain" "$key" "$keystore"; do [ -z "$x" ] || echo "$x"; done; }

config_ok() {
  [ "$type" = apache ] || return 0 # tomcat has no safe way to test its configuration
  for c in apache2ctl apachectl httpd; do
    command -v "$c" >/dev/null 2>&1 || continue
    "$c" -t 2>&1; return $?
  done
  echo "no apachectl, so the configuration cannot be tested"; return 1
}

# Apache reads its certificates again on a reload; Tomcat only when it starts.
apply() {
  verb=reload; [ "$type" = tomcat ] && verb=restart
  if command -v systemctl >/dev/null 2>&1; then
    systemctl "$verb" "$unit" 2>&1 && sleep "${SETTLE:-2}" && systemctl is-active --quiet "$unit"
  elif command -v rc-service >/dev/null 2>&1; then
    rc-service "$unit" "$verb" 2>&1 && sleep "${SETTLE:-2}" && rc-service "$unit" status >/dev/null 2>&1
  else
    echo "no systemctl or rc-service"; return 1
  fi
}

# put SRC DST: replace DST's contents in one step, keeping its owner and mode. The new file is made in the
# same directory, which safe_file has shown only root can write to.
put() {
  t=$(mktemp "${2%/*}/.certsmith.XXXXXX") || return 1
  if cp -p -- "$2" "$t" && cat -- "$1" > "$t"; then
    if command -v restorecon >/dev/null 2>&1; then chcon --reference="$2" "$t" 2>/dev/null || true; fi
    mv -f -- "$t" "$2" && return 0
  fi
  rm -f -- "$t"; return 1
}
backup() { rm -f -- "$1.certsmith-prev" && cp -p -- "$1" "$1.certsmith-prev"; }
restore_all() {
  r=0
  for x in $(files); do
    if [ -f "$x.certsmith-prev" ] && [ ! -L "$x.certsmith-prev" ]; then put "$x.certsmith-prev" "$x" || r=1; else r=1; fi
  done
  return $r
}

lock() {
  mkdir "$RUN/certsmith-install.lock" 2>/dev/null || die "another change is running on this server (if not, remove $RUN/certsmith-install.lock)"
  W=''
  trap 'rm -rf -- "${W:-/nonexistent}"; rmdir "$RUN/certsmith-install.lock" 2>/dev/null' EXIT
  trap 'exit 1' HUP INT TERM
  W=$(mktemp -d "$RUN/certsmith.XXXXXX") || die "cannot make a working directory"
}

do_install() {
  load "$1"
  command -v openssl >/dev/null 2>&1 || die "openssl is needed on this server"
  lock
  head -c "$MAXBYTES" > "$W/in"
  # key first or last, then the certificate, then its chain
  awk -v d="$W" '
    /^-----BEGIN .*PRIVATE KEY-----$/ { k++; o=d "/key" }
    /^-----BEGIN CERTIFICATE-----$/   { n++; o=d (n==1 ? "/leaf" : "/chain") }
    o != "" { print > o }
    /^-----END /                      { o="" }
    END { exit !(k==1 && n>=1) }' "$W/in" || die "what was sent is not one private key and a certificate"
  : >> "$W/chain"
  a=$(openssl x509 -in "$W/leaf" -noout -pubkey 2>/dev/null) && b=$(openssl pkey -in "$W/key" -pubout 2>/dev/null) ||
    die "what was sent could not be read as a certificate and key"
  [ -n "$a" ] && [ "$a" = "$b" ] || die "the private key does not belong to the certificate"
  cat "$W/leaf" "$W/chain" > "$W/fullchain"

  if [ -n "$keystore" ]; then
    set -- -export -inkey "$W/key" -in "$W/leaf" -name "$alias" -passout "file:$pwfile" -out "$W/keystore"
    [ ! -s "$W/chain" ] || set -- "$@" -certfile "$W/chain"
    openssl pkcs12 "$@" 2>&1 || die "the keystore could not be made"
  fi
  for x in $(files); do backup "$x" || die "cannot keep a copy of $x: nothing was changed"; done

  ok=1
  if [ -n "$keystore" ]; then
    put "$W/keystore" "$keystore" || ok=0
  else
    src=fullchain; [ -z "$chain" ] || src=leaf
    put "$W/key" "$key" && put "$W/$src" "$cert" || ok=0
    if [ $ok = 1 ] && [ -n "$chain" ]; then put "$W/chain" "$chain" || ok=0; fi
  fi
  if [ $ok = 0 ]; then restore_all; die "the files could not be written: the previous ones were put back"; fi
  if ! out=$(config_ok); then
    restore_all || die "the configuration test failed and the previous files could NOT all be put back: $out"
    die "the configuration test failed, the previous files were put back and nothing was reloaded: $out"
  fi
  if ! out=$(apply); then
    restore_all || die "$unit did not accept the certificate and the previous files could NOT all be put back: $out"
    apply >/dev/null || die "$unit did not accept the certificate; the previous files were put back but it is NOT running: $out"
    die "$unit did not accept the certificate, and the previous files were put back: $out"
  fi
  echo "installed $id"
}

do_rollback() {
  load "$1"
  lock
  restore_all || die "there is no complete previous set of files to go back to"
  out=$(config_ok) || die "the previous files were put back but the configuration test fails: $out"
  out=$(apply) || die "the previous files were put back but $unit is NOT running: $out"
  echo "rolled back $id"
}

# one line per approved service: id, type, unit, port, name, expiry (tab separated)
do_list() {
  echo "certsmith-install $VERSION"
  for f in "$CONF"/*; do
    [ -f "$f" ] || continue
    i=${f##*/}
    if line=$( (load "$i"; e=''; [ -z "$cert" ] || e=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null)
      printf '%s\t%s\t%s\t%s\t%s\t%s' "$i" "$type" "$unit" "$port" "$name" "${e#notAfter=}") 2>/dev/null); then
      printf '%s\n' "$line"
    else
      printf '%s\terror\n' "$i"
    fi
  done
}

# dispatch for CertSmith: exactly these three, with one valid id where one is needed
remote() {
  need_root
  case "$#:${1:-}" in
    1:list) do_list ;;
    2:install) id=$2; valid_id "$id" || die "not a service id"; do_install "$id" ;;
    2:rollback) id=$2; valid_id "$id" || die "not a service id"; do_rollback "$id" ;;
    *) die "not allowed" ;;
  esac
}

# The forced command of CertSmith's key. What the client asked for is only ever compared, never run.
from_ssh() {
  case ${SSH_ORIGINAL_COMMAND:-} in
    list) set -- list ;;
    "install "*) set -- install "${SSH_ORIGINAL_COMMAND#install }" ;;
    "rollback "*) set -- rollback "${SSH_ORIGINAL_COMMAND#rollback }" ;;
    *) die "this key can only be used by CertSmith" ;;
  esac
  [ $# = 1 ] || valid_id "$2" || die "not a service id"
  [ "$(id -u)" != "$OWNER" ] || { remote "$@"; return; }
  exec sudo -n "$SELF" remote "$@"
}

# ---- the administrator's commands ------------------------------------------------------------

setup() {
  need_root
  pub='' from=''
  while [ $# -gt 0 ]; do
    case $1 in
      --key) pub=${2:-}; shift 2 || die "--key needs a value" ;;
      --from) from=${2:-}; shift 2 || die "--from needs a value" ;;
      *) die "unknown option $1" ;;
    esac
  done
  case $pub in "ssh-ed25519 AAAA"*) ;; *) die "--key must be the public key CertSmith shows (ssh-ed25519 AAAA...)" ;; esac
  case $pub in *[!A-Za-z0-9+/=@.\ _-]*) die "--key has characters a public key does not" ;; esac
  case $from in *[!0-9A-Fa-f:./,]*) die "--from must be an IP address" ;; esac
  command -v sudo >/dev/null 2>&1 || die "sudo is needed on this server"
  command -v openssl >/dev/null 2>&1 || die "openssl is needed on this server"

  mkdir -p "$CONF" "${SELF%/*}" "${SUDOERS%/*}" && chmod 755 "${CONF%/*}" && chmod 700 "$CONF" || die "cannot make $CONF"
  if [ "$0" != "$SELF" ]; then cp -- "$0" "$SELF.new" && chown "$OWNER" "$SELF.new" && chmod 755 "$SELF.new" && mv -f "$SELF.new" "$SELF" || die "cannot install $SELF"; fi
  if ! id "$ACCOUNT" >/dev/null 2>&1; then
    useradd --system --home-dir "$HOMEDIR" --shell /bin/sh "$ACCOUNT" || die "cannot make the account $ACCOUNT"
  fi
  # The home directory and key file belong to root, so the account cannot loosen its own restrictions.
  mkdir -p "$HOMEDIR/.ssh" && chown -R "$OWNER" "$HOMEDIR" && chmod 755 "$HOMEDIR" "$HOMEDIR/.ssh" || die "cannot make $HOMEDIR"
  opts="restrict,command=\"$SELF ssh\""
  [ -z "$from" ] || opts="from=\"$from\",$opts"
  printf '%s %s\n' "$opts" "$pub" > "$HOMEDIR/.ssh/authorized_keys" && chmod 644 "$HOMEDIR/.ssh/authorized_keys" || die "cannot write the key"
  # Only "remote" may be run as root through this account, and it accepts three fixed actions.
  printf 'Defaults:%s !requiretty, env_reset\n%s ALL=(root) NOPASSWD: %s remote *\n' "$ACCOUNT" "$ACCOUNT" "$SELF" > "$SUDOERS.new" &&
    chmod 440 "$SUDOERS.new" || die "cannot write $SUDOERS"
  if command -v visudo >/dev/null 2>&1 && ! visudo -cqf "$SUDOERS.new"; then rm -f "$SUDOERS.new"; die "the sudo rule was refused"; fi
  mv -f "$SUDOERS.new" "$SUDOERS"
  if command -v restorecon >/dev/null 2>&1; then restorecon -R "$HOMEDIR" "$SELF" "$SUDOERS" 2>/dev/null || true; fi
  echo "Ready. Approve each service CertSmith may manage with: certsmith-install approve"
  echo "To see what this server has: certsmith-install find"
}

find_services() {
  need_root
  echo "Apache certificate settings:"
  grep -rHisE '^[[:space:]]*SSLCertificate(File|KeyFile|ChainFile)[[:space:]]' "$ROOT/etc/apache2" "$ROOT/etc/httpd" 2>/dev/null | sed 's/^/  /' | sort -u
  echo "Tomcat certificate settings (passwords not shown):"
  for x in "$ROOT"/etc/tomcat*/server.xml "$ROOT"/opt/*tomcat*/conf/server.xml "$ROOT"/usr/share/tomcat*/conf/server.xml "$ROOT"/var/lib/tomcat*/conf/server.xml; do
    [ -f "$x" ] || continue
    grep -noE '(certificateFile|certificateKeyFile|certificateChainFile|certificateKeystoreFile|certificateKeyAlias|keystoreFile|keyAlias)="[^"]*"' "$x" | sed "s|^|  $x:|"
  done
}

approve() {
  need_root
  valid_id "${1:-}" || die "approve needs an id: small letters, digits and dashes"
  id=$1; shift
  type='' cert='' key='' chain='' keystore='' pwfile='' alias=tomcat unit='' port='' name=''
  while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case $1 in
      --type) type=$2 ;; --cert) cert=$2 ;; --key) key=$2 ;; --chain) chain=$2 ;; --keystore) keystore=$2 ;;
      --password-file) pwfile=$2 ;; --alias) alias=$2 ;; --unit) unit=$2 ;; --port) port=$2 ;; --name) name=$2 ;;
      *) die "unknown option $1" ;;
    esac
    shift 2
  done
  if [ -z "$port" ]; then port=443; [ "$type" = tomcat ] && port=8443; fi
  if [ -z "$unit" ]; then
    case $type in
      apache) if [ -d "$ROOT/etc/apache2" ]; then unit=apache2; else unit=httpd; fi ;;
      tomcat) die "--unit is needed: the name of Tomcat's service, such as tomcat10" ;;
    esac
  fi
  check_service
  mkdir -p "$CONF" && chmod 700 "$CONF" || die "cannot make $CONF"
  { printf 'type=%s\nunit=%s\nport=%s\nname=%s\n' "$type" "$unit" "$port" "$name"
    if [ -n "$keystore" ]; then printf 'keystore=%s\npwfile=%s\nalias=%s\n' "$keystore" "$pwfile" "$alias"
    else printf 'cert=%s\nkey=%s\nchain=%s\n' "$cert" "$key" "$chain"; fi
  } > "$CONF/$id" && chmod 600 "$CONF/$id" || die "cannot write $CONF/$id"
  echo "approved $id: CertSmith may replace $(files | tr '\n' ' ')and $([ "$type" = tomcat ] && echo restart || echo reload) $unit"
}

remove_service() { need_root; valid_id "${1:-}" || die "remove needs an id"; rm -f -- "$CONF/$1"; echo "removed $1 (its files were left as they are)"; }

uninstall() {
  need_root
  rm -f -- "$SUDOERS" "$HOMEDIR/.ssh/authorized_keys"
  if id "$ACCOUNT" >/dev/null 2>&1; then userdel "$ACCOUNT" 2>/dev/null || true; fi
  rm -rf -- "$HOMEDIR" "${CONF%/*}"
  rm -f -- "$SELF"
  echo "removed (the certificate files in use were left as they are)"
}

cmd=${1:-}
[ $# -eq 0 ] || shift
case $cmd in
  ssh) from_ssh ;;
  remote) remote "$@" ;;
  setup) setup "$@" ;;
  find) find_services ;;
  approve) approve "$@" ;;
  remove) remove_service "$@" ;;
  uninstall) uninstall ;;
  *) sed -n '2,/^set -u/p' "$0" | sed -n 's/^# \{0,1\}//p'; exit 2 ;;
esac
