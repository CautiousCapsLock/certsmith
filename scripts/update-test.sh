#!/bin/sh
# Updates a real installation on a throwaway systemd machine (a CI runner), with a key made for the purpose:
# a good release, a tampered one, and one whose program does not start. It changes the machine.
set -eu
[ "${CI:-}" = true ] || { echo "only for a CI runner" >&2; exit 1; }
cd "$(dirname "$0")/.."
W=$(mktemp -d)
R=CautiousCapsLock/certsmith
PORT=8765
RELEASE_SIGNING_KEY=$(go run ./scripts/sign -generate)
export RELEASE_SIGNING_KEY
arch=$(go env GOARCH)

# package VERSION: a signed release in the release host's layout
package() {
  v=$1; pkg=certsmith-$v-linux-$arch
  mkdir -p "$W/stage/$pkg" "$W/www/$R/releases/download/v$v"
  if [ "${2:-}" = broken ]; then
    printf '#!/bin/sh\nexit 1\n' > "$W/stage/$pkg/certsmith-linux-$arch"; chmod +x "$W/stage/$pkg/certsmith-linux-$arch"
  else
    CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$v -X main.updateBase=http://127.0.0.1:$PORT" -o "$W/stage/$pkg/certsmith-linux-$arch" ./cmd/certsmith
  fi
  cp deploy/install.sh deploy/certsmith*.service deploy/certsmith-update.path internal/web/static/THIRD_PARTY_NOTICES.txt "$W/stage/$pkg/"
  d=$W/www/$R/releases/download/v$v
  tar -C "$W/stage" -czf "$d/$pkg.tar.gz" "$pkg"
  (cd "$d" && sha256sum ./*.tar.gz > SHA256SUMS)
  go run ./scripts/sign "$d/SHA256SUMS"
}
offer() { mkdir -p "$W/www/repos/$R/releases"; printf '{"tag_name":"v%s","html_url":"https://example.com/r"}' "$1" > "$W/www/repos/$R/releases/latest"; }

package 0.0.1; package 0.0.2; package 0.0.3; package 0.0.4 broken
printf x >> "$W/www/$R/releases/download/v0.0.3/certsmith-0.0.3-linux-$arch.tar.gz"
(cd "$W/www" && exec python3 -m http.server $PORT --bind 127.0.0.1 >/dev/null 2>&1) &
offer 0.0.2

cd "$W/stage/certsmith-0.0.1-linux-$arch"
sudo sh ./install.sh --listen 127.0.0.1:8443 --no-firewall --no-auto-updates
echo "CERTSMITH_UPDATE_API=http://127.0.0.1:$PORT" | sudo tee -a /etc/certsmith/certsmith.env >/dev/null
sudo systemctl restart certsmith
systemctl is-active certsmith-update.path
# the master key is sealed by systemd-creds and has left the data directory
sudo test -f /etc/credstore.encrypted/certsmith-master-key || { echo "FAIL: the master key was not sealed" >&2; exit 1; }
! sudo test -e /var/lib/certsmith/master.key || { echo "FAIL: master.key is still in the data directory" >&2; exit 1; }
[ "$(sudo stat -c '%a %U' /root/certsmith-recovery-key.txt)" = "600 root" ] || { echo "FAIL: the recovery key file" >&2; exit 1; }
sudo grep -qE '^  [0-9a-f]{64}$' /root/certsmith-recovery-key.txt || { echo "FAIL: no key in the recovery file" >&2; exit 1; }

api() { curl -sk -c "$W/jar" -b "$W/jar" -H 'X-Certsmith: 1' -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:8443$2" ${3:+-d "$3"}; }
up() { i=0; until curl -sk https://127.0.0.1:8443/ >/dev/null; do i=$((i + 1)); [ $i -lt 60 ] || { echo "CertSmith is not up" >&2; exit 1; }; sleep 1; done; }
up
api POST /api/setup '{"username":"admin","password":"correct horse battery"}'; echo
login() { up; api POST /api/login '{"username":"admin","password":"correct horse battery"}' >/dev/null; }
fail() { echo "FAIL: $1" >&2; api GET /api/update/status >&2; sudo journalctl -u certsmith-update -u certsmith -n 60 --no-pager >&2; exit 1; }
# try VERSION OUTCOME RUNNING: ask for an update and see how it ends
try() {
  offer "$1"; login; sleep 11 # a check is answered from memory for ten seconds
  api POST /api/update/check; echo
  case $(api POST /api/update/apply "{\"version\":\"v$1\",\"confirm\":\"correct horse battery\"}") in *started*) ;; *) fail "v$1 was not accepted" ;; esac
  i=0
  while :; do
    s=$(cat /run/certsmith-update/status.json 2>/dev/null || true)
    case $s in *"\"version\":\"v$1\""*"\"state\":\"$2\""*) break ;; *"\"version\":\"v$1\""*'"state":"done"'* | *"\"version\":\"v$1\""*'"state":"failed"'*) fail "v$1 ended otherwise: $s" ;; esac
    i=$((i + 1)); [ $i -lt 120 ] || fail "v$1 did not end: $s"; sleep 1
  done
  echo "$s"
  login
  [ "$(/usr/local/bin/certsmith -version)" = "$3" ] || fail "the installed program is $(/usr/local/bin/certsmith -version)"
  case $(api GET /api/update/status) in *"\"version\":\"$3\""*) ;; *) fail "the running version is not $3" ;; esac
  systemctl is-active --quiet certsmith || fail "the service does not run"
  ! sudo test -e /var/lib/certsmith/update/request || fail "the request is still there"
  echo "ok: v$1 $2, running $3"
}
try 0.0.2 done 0.0.2
try 0.0.3 failed 0.0.2
try 0.0.4 failed 0.0.2
api GET /api/state | grep -q '"me":"admin"' || fail "the data did not survive"
# still sealed after three updates, and the key in the recovery file is the one that opens the data
! sudo test -e /var/lib/certsmith/master.key || fail "an update put master.key back"
[ "$(sudo systemd-creds decrypt --name=certsmith-master-key /etc/credstore.encrypted/certsmith-master-key -)" = "$(sudo sed -n 's/^  \([0-9a-f]\{64\}\)$/\1/p' /root/certsmith-recovery-key.txt)" ] || fail "the recovery key is not the sealed key"
sudo sh -c 'ls -l /var/backups/certsmith && tar tzf "$(ls /var/backups/certsmith/before-0.0.2-* | head -1)" | grep -x db.json'
[ "$(sudo stat -c '%a %U' /var/backups/certsmith)" = "700 root" ] || fail "the backups can be read by others"
# a request written by the service's account for an older version is refused
sudo -u certsmith sh -c 'mkdir -p /var/lib/certsmith/update && echo "{\"version\":\"v0.0.1\"}" > /var/lib/certsmith/update/r && mv /var/lib/certsmith/update/r /var/lib/certsmith/update/request'
sleep 5
grep -q 'not newer' /run/certsmith-update/status.json || fail "a downgrade was not refused"
echo "all good"
