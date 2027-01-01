#!/usr/bin/env bash
# Start a throwaway CrowdSec without Docker, for captures and measurements.
# It never touches a CrowdSec you already run: own folder, own port, no Central API.
#
#   scripts/crowdsec-lab.sh <crowdsec root> capture <output folder>   save real outputs for the tests
#   scripts/crowdsec-lab.sh <crowdsec root> bench [number of bans]    measure stream and cscli
#   scripts/crowdsec-lab.sh <crowdsec root> run <command...>          run a command against it, e.g. the integration tests
#
# <crowdsec root> is an unpacked crowdsecurity/crowdsec image, for example:
#   id=$(docker create crowdsecurity/crowdsec:latest); mkdir root; docker export "$id" | tar -x -C root; docker rm "$id"
set -euo pipefail
root=$(cd "$1" && pwd); mode=$2; arg=${3:-}
[ -n "$arg" ] && [ "$mode" = capture ] && { mkdir -p "$arg"; arg=$(cd "$arg" && pwd); }
port=${LAB_PORT:-18081}
w=$(mktemp -d); pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; wait 2>/dev/null; rm -rf "$w"' EXIT
mkdir -p "$w/data" "$w/log"; cp -r "$root/staging/etc/crowdsec" "$w/etc"; cd "$w"
sed -i "s#/etc/crowdsec#$w/etc#g; s#/var/lib/crowdsec/data#$w/data#g; s#/var/log#$w/log#g; s#/usr/local/lib/crowdsec#$root/usr/local/lib/crowdsec#g; s#/var/run#$w#g" etc/*.yaml
printf 'common: {daemonize: false, log_media: stdout}\napi: {server: {listen_uri: 127.0.0.1:%s, online_client: null}}\nprometheus: {enabled: false}\n' "$port" > etc/config.yaml.local
printf 'url: http://127.0.0.1:%s\nlogin: lab\npassword: lab\n' "$port" > etc/local_api_credentials.yaml
cs() { "$root/usr/local/bin/cscli" -c "$w/etc/config.yaml" "$@"; }
key=lab-only-$RANDOM$RANDOM
cs machines add lab --password "lab-only-password" --force -f etc/local_api_credentials.yaml >/dev/null 2>&1
cs bouncers add manager -k "$key" >/dev/null 2>&1
"$root/usr/local/bin/crowdsec" -c etc/config.yaml -no-cs > cs.log 2>&1 & pid=$!
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/health" >/dev/null 2>&1 && break; sleep .2; done
stream() { curl -fsS -H "X-Api-Key: $key" "http://127.0.0.1:$port/v1/decisions/stream$1"; }

if [ "$mode" = run ]; then
  cd "$OLDPWD"; shift 2
  LAB_CSCLI="$root/usr/local/bin/cscli" LAB_CONFIG="$w/etc/config.yaml" LAB_URL="http://127.0.0.1:$port" LAB_KEY="$key" "$@"
elif [ "$mode" = capture ]; then
  cs decisions add -i 203.0.113.48 -d 4h -R "crowdsecurity/http-probing" >/dev/null 2>&1
  cs decisions add -r 198.51.100.0/28 -d 24h -R 'Repeated, "quoted" reason' >/dev/null 2>&1
  cs decisions add -i 2001:db8:4c::17 -d 1h -t captcha -R "bad bot" >/dev/null 2>&1
  cs decisions list -o raw > "$arg/decisions.csv"
  stream '?startup=true' > "$arg/stream-startup.json"
  cs decisions delete -i 203.0.113.48 >/dev/null 2>&1
  cs decisions add -i 192.0.2.71 -d 1h -R manual >/dev/null 2>&1; sleep 1
  stream '' > "$arg/stream-delta.json"; sleep 1
  stream '' > "$arg/stream-idle.json"
  cs allowlists create family -d "Home and family" >/dev/null 2>&1
  cs allowlists add family 192.0.2.0/29 -d "Home" >/dev/null 2>&1
  cs allowlists inspect family -o json > "$arg/allowlist.json"
  cs bouncers list -o json > "$arg/bouncers.json"
  cs version 2>&1 | head -1 > "$arg/version.txt"
  sed -i "s#$w#/lab#g" "$arg"/*; ls -l "$arg"
else
  n=${arg:-100000}
  python3 -Ic "
import random
random.seed(1); print('duration,scope,value')
for i in random.sample(range(1<<24,200<<24),$n): print(f'24h,ip,{i>>24}.{i>>16&255}.{i>>8&255}.{i&255}')" > ips.csv
  cs decisions import -i ips.csv --batch 1000 >/dev/null 2>&1
  t() { curl -fsS -H "X-Api-Key: $key" -o /dev/null -w "$1: %{time_total} s, %{size_download} bytes\n" "http://127.0.0.1:$port/v1/decisions/stream$2"; }
  m() { local l=$1; shift; python3 -Ic "
import resource,subprocess,sys,time
t=time.time(); p=subprocess.Popen(sys.argv[2:],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL); n=0
while b:=p.stdout.read(65536): n+=len(b)
p.wait(); print(f'{sys.argv[1]}: {time.time()-t:.2f} s, {n} bytes, {resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss//1024} MB peak')" "$l" "$root/usr/local/bin/cscli" -c "$w/etc/config.yaml" "$@"; }
  echo "$n bans"; t "stream, everything" '?startup=true'; t "stream, nothing new" ''
  m "cscli, everything, raw" decisions list -l 0 -o raw; m "cscli, everything, json" decisions list -l 0 -o json; sleep 4; m "cscli, last 3 s, raw" decisions list --since 3s -o raw
  awk '/VmRSS|VmHWM/{print "CrowdSec "$1,$2/1024" MB"}' "/proc/$pid/status"
fi
