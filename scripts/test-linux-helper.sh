#!/bin/sh
# Tests the Linux helper (internal/web/static/certsmith-install.sh) without root: a copy of it works under
# a temporary root and as this user, and the system commands it calls are stubs. Covers what it accepts,
# refuses, replaces and puts back; not sshd, sudo or the real services.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(cd "$(mktemp -d)" && pwd -P)
[ -n "$work" ] && [ -d "$work" ] || exit 1
trap 'rm -rf "${work:?}"' EXIT INT TERM
passes=0; fails=0; out=''
pass() { passes=$((passes + 1)); printf '  ok    %s\n' "$1"; }
fail() { fails=$((fails + 1)); printf '  FAIL  %s\n        %s\n' "$1" "$out"; }
ok()   { d=$1; shift; if out=$("$@" 2>&1); then pass "$d"; else fail "$d"; fi; }
no()   { d=$1; w=$2; shift 2; if out=$("$@" 2>&1); then fail "$d"; else has "$d" "$w"; fi; }
has()  { case $out in *"$2"*) pass "$1" ;; *) fail "$1" ;; esac; }
hasnt() { case $out in *"$2"*) fail "$1" ;; *) pass "$1" ;; esac; }
is()   { if [ "$out" = "$2" ]; then pass "$1"; else fail "$1"; fi; }
same() { out="$2 and $3 differ"; if cmp -s "$2" "$3"; then pass "$1"; else fail "$1"; fi; }
mode() { out=$(ls -l "$2"); case $out in "$3"*) pass "$1" ;; *) fail "$1" ;; esac; }

S=$work/stubs; H=$work/helper.sh
mkdir -p "$S"
stub() { printf '#!/bin/sh\n%s\n' "$2" > "$S/$1"; chmod +x "$S/$1"; }
stub systemctl 'echo "systemctl $*" >> "$L"; [ ! -f "$L.fail-$1" ]'
stub apache2ctl 'echo "apache2ctl $*" >> "$L"; [ ! -f "$L.badconf" ] || { echo "Syntax error"; exit 1; }'
for x in sleep useradd chown restorecon chcon visudo sudo; do stub "$x" 'exit 0'; done
ossl=$(dirname "$(command -v openssl)")

for n in old new other ca; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$n.example" -keyout "$work/$n.key" -out "$work/$n.pem" 2>/dev/null
done
cat "$work/new.pem" "$work/ca.pem" > "$work/newfull.pem"

h() { "$SH" "$H" "$@"; }
asssh() { SSH_ORIGINAL_COMMAND=$1 "$SH" "$H" ssh; }
feed() { b=$1; shift; cat "$work/$b.key" "$work/$b.pem" "$work/ca.pem" | h "$@"; }
feedfiles() { for x in "$@"; do cat "$work/$x"; done | h remote install web; }

run_all() {
  echo "== $SH"
  R=$work/root-$SH; L=$R.log; export L
  mkdir -p "$R/run" "$R/etc/ssl" "$R/etc/apache2" "$R/etc/tomcat10" "$R/opt/shared"
  chmod 755 "$R" "$R/etc" "$R/etc/ssl" "$R/etc/apache2" "$R/etc/tomcat10" "$R/run" "$R/opt"
  sed -e "s#^ROOT=.*#ROOT='$R'#" -e "s#^OWNER=.*#OWNER=$(id -u)#" -e "s#^PATH=.*#PATH='$S:$ossl:/usr/sbin:/usr/bin:/sbin:/bin'#" \
    "$here/internal/web/static/certsmith-install.sh" > "$H"
  C=$R/etc/ssl/web.pem; K=$R/etc/ssl/web.key; P=$R/etc/tomcat10/ssl.p12; W=$R/etc/tomcat10/pass
  reset() {
    cp "$work/old.pem" "$C"; cp "$work/old.key" "$K"; chmod 644 "$C"; chmod 640 "$K"
    rm -f "$C.certsmith-prev" "$K.certsmith-prev" "$L.badconf" "$L.fail-reload" "$L.fail-is-active"; : > "$L"
  }
  reset; echo secret > "$W"; chmod 600 "$W"; echo oldstore > "$P"; chmod 640 "$P"

  # what may be approved
  ok "approves Apache files" h approve web --type apache --cert "$C" --key "$K" --name www.example.com
  mode "only root can read what was approved" "$R/etc/certsmith-ssh/services/web" "-rw-------"
  no "refuses an unknown type" "type must be" h approve x --type nginx --cert "$C" --key "$K" --unit nginx
  no "refuses an id that is a path" "approve needs an id" h approve ../x --type apache --cert "$C" --key "$K"
  no "refuses a relative path" "not a usable path" h approve x --type apache --cert web.pem --key "$K"
  no "refuses .. in a path" "not a usable path" h approve x --type apache --cert "$R/etc/../etc/ssl/web.pem" --key "$K"
  no "refuses a path with a space" "not a usable path" h approve x --type apache --cert "$R/etc/ssl/a b" --key "$K"
  no "refuses the same file twice" "different files" h approve x --type apache --cert "$C" --key "$C"
  no "refuses a unit that is an option" "unit name" h approve x --type apache --unit --force --cert "$C" --key "$K"
  no "refuses a unit with a command in it" "unit name" h approve x --type apache --unit 'a;id' --cert "$C" --key "$K"
  no "refuses a bad port" "not a port" h approve x --type apache --port 99999 --cert "$C" --key "$K"
  ln -s "$C" "$R/etc/ssl/link.pem"
  no "refuses a link" "is a link" h approve x --type apache --cert "$R/etc/ssl/link.pem" --key "$K"
  cp "$C" "$R/opt/shared/c.pem"; chmod 777 "$R/opt/shared"
  no "refuses a directory others can write to" "not writable by others" h approve x --type apache --cert "$R/opt/shared/c.pem" --key "$K"
  chmod 775 "$R/opt/shared"
  no "refuses a directory a group can write to" "not writable by others" h approve x --type apache --cert "$R/opt/shared/c.pem" --key "$K"
  ln -s "$R/etc/ssl" "$R/etc/ssl-link"
  no "refuses a directory that is a link" "real directory" h approve x --type apache --cert "$R/etc/ssl-link/web.pem" --key "$K"
  no "needs Tomcat's unit" "--unit is needed" h approve app --type tomcat --keystore "$P" --password-file "$W"
  ok "approves a Tomcat keystore" h approve app --type tomcat --unit tomcat10 --keystore "$P" --password-file "$W" --alias tomcat

  # what CertSmith's key can do
  ok "list works over SSH" asssh list
  has "list describes the service" "web	apache	apache2	443	www.example.com	"
  for c in "" id "list; id" "install" "install web; id" "install ../web" "install web x" "approve web" "setup" "remote list" "uninstall" 'install $(id)' 'install `id`' "install *"; do
    no "refuses over SSH: '$c'" "certsmith-install:" asssh "$c"
  done
  no "sudo cannot reach approve" "not allowed" h remote approve web
  no "sudo cannot reach uninstall" "not allowed" h remote uninstall
  no "refuses a service that was not approved" "not approved" feed new remote install nope

  # replacing
  reset
  ok "installs" feed new remote install web
  same "the certificate and its chain are in place" "$C" "$work/newfull.pem"
  same "the key is in place" "$K" "$work/new.key"
  mode "the key keeps its mode" "$K" "-rw-r-----"
  same "the previous key is kept" "$K.certsmith-prev" "$work/old.key"
  out=$(tr '\n' ' ' < "$L"); has "tested, then reloaded" "apache2ctl -t systemctl reload apache2"
  ok "rolls back" h remote rollback web
  same "rollback restores the certificate" "$C" "$work/old.pem"
  same "rollback restores the key" "$K" "$work/old.key"
  reset
  no "refuses a key of another certificate" "does not belong" feedfiles other.key new.pem
  no "refuses two keys" "not one private key" feedfiles other.key new.key new.pem
  no "refuses a key alone" "not one private key" feedfiles new.key
  no "refuses a certificate alone" "not one private key" feedfiles new.pem
  no "refuses nothing at all" "not one private key" feedfiles
  same "none of that changed the certificate" "$C" "$work/old.pem"

  # going back
  touch "$L.badconf"
  no "a failed configuration test is reported" "nothing was reloaded" feed new remote install web
  same "and the certificate is put back" "$C" "$work/old.pem"
  same "and the key is put back" "$K" "$work/old.key"
  out=$(cat "$L"); hasnt "and nothing was reloaded" "reload"
  reset; touch "$L.fail-reload"
  no "a failed reload is reported" "NOT running" feed new remote install web
  same "and the key is put back too" "$K" "$work/old.key"
  reset; touch "$L.fail-is-active"
  no "a service that stops is reported" "did not accept" feed new remote install web
  same "and its certificate is put back" "$C" "$work/old.pem"
  reset
  no "nothing to roll back to" "no complete previous set" h remote rollback web

  # Tomcat
  ok "installs a keystore" feed new remote install app
  out=$(openssl pkcs12 -in "$P" -passin pass:secret -nodes 2>&1)
  has "the keystore opens with its password" "new.example"
  has "the keystore has the alias" "friendlyName: tomcat"
  has "the keystore has the chain" "ca.example"
  out=$(cat "$L"); has "Tomcat is restarted" "systemctl restart tomcat10"
  mode "the keystore keeps its mode" "$P" "-rw-r-----"
  ok "keystore rolls back" h remote rollback app
  out=$(cat "$P"); is "the old keystore is back" oldstore

  # tampering after approval
  chmod 666 "$R/etc/certsmith-ssh/services/web"
  no "refuses settings others can change" "other than root" feed new remote install web
  chmod 600 "$R/etc/certsmith-ssh/services/web"
  mv "$C" "$C.real"; ln -s "$C.real" "$C"
  no "refuses a file swapped for a link" "is a link" feed new remote install web
  ok "list still answers" asssh list
  has "and marks that service" "web	error"
  mv -f "$C.real" "$C"
  mkdir "$R/run/certsmith-install.lock"
  no "one change at a time" "another change" feed new remote install web
  rmdir "$R/run/certsmith-install.lock"
  out=$(ls "$R/run"); is "nothing is left in /run" ""
  out=$(ls -A "$R/etc/ssl" "$R/etc/tomcat10" | grep '^\.certsmith'); is "no temporary files are left" ""

  # setup
  pub='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample certsmith'
  ok "sets up" h setup --key "$pub" --from 192.0.2.10
  out=$(cat "$R/home/certsmith-ssh/.ssh/authorized_keys")
  is "the key is tied to the helper" "from=\"192.0.2.10\",restrict,command=\"$R/usr/local/sbin/certsmith-install ssh\" $pub"
  out=$(cat "$R/etc/sudoers.d/certsmith-ssh"); has "sudo allows only remote" "NOPASSWD: $R/usr/local/sbin/certsmith-install remote *"
  no "refuses a key with options smuggled in" "characters" h setup --key 'ssh-ed25519 AAAA" ssh-rsa'
  no "refuses a second line in the key" "characters" h setup --key "$(printf 'ssh-ed25519 AAAA\nssh-rsa BBBB')"
  no "refuses another kind of key" "must be the public key" h setup --key 'command="x" ssh-ed25519 AAAA'
  no "refuses a bad --from" "IP address" h setup --key "$pub" --from '*'
}

SH=sh; run_all
if command -v dash >/dev/null 2>&1; then SH=dash; run_all; fi
printf '\n%s passed, %s failed\n' "$passes" "$fails"
[ "$fails" = 0 ]
