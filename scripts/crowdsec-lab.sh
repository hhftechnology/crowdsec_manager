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
(: < "/dev/tcp/127.0.0.1/$port") 2>/dev/null && { echo "port $port is in use, choose another with LAB_PORT" >&2; exit 1; }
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
stream() { curl -fsS -H "X-Api-Key: $key" "http://127.0.0.1:$port/v1/decisions/stream?dedup=false&scopes=ip,range,country,as$1"; }

if [ "$mode" = run ]; then
  cd "$OLDPWD"; shift 2
  LAB_CSCLI="$root/usr/local/bin/cscli" LAB_CONFIG="$w/etc/config.yaml" LAB_URL="http://127.0.0.1:$port" LAB_KEY="$key" LAB_PASSWORD="lab-only-password" "$@"
elif [ "$mode" = capture ]; then
  # Save what a command prints, and note the command. "err" saves its error output instead.
  note() { printf '%-26s %s\n' "$1" "$2" >> "$arg/commands.txt"; }
  out() { note "$1" "cscli ${*:2}"; cs "${@:2}" > "$arg/$1" 2>/dev/null; }
  err() { note "$1" "cscli ${*:2} (stderr)"; cs "${@:2}" 2> "$arg/$1" >/dev/null || true; }
  get() { note "$1" "GET /v1/decisions/stream?dedup=false&scopes=ip,range,country,as$2"; stream "$2" > "$arg/$1"; }
  quiet() { cs "$@" >/dev/null 2>&1; }
  # Alerts as CrowdSec itself sends them, for what cscli can't make: origin, address, hours, simulated.
  alert() {
    local token now; now=$(date -u +%FT%TZ)
    token=$(curl -fsS "http://127.0.0.1:$port/v1/watchers/login" -d '{"machine_id":"lab","password":"lab-only-password"}' | sed 's/.*"token":"\([^"]*\)".*/\1/')
    printf '[{"capacity":1,"events":[],"events_count":1,"leakspeed":"1s","message":"","scenario":"lab/%s","scenario_hash":"","scenario_version":"","simulated":%s,"source":{"scope":"Ip","value":"%s"},"start_at":"%s","stop_at":"%s","decisions":[{"origin":"%s","scope":"Ip","value":"%s","type":"ban","duration":"%sh","scenario":"lab/%s","simulated":%s}]}]' \
      "$1" "$4" "$2" "$now" "$now" "$1" "$2" "$3" "$1" "$4" |
      curl -fsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' "http://127.0.0.1:$port/v1/alerts" --data @- >/dev/null
  }
  echo "# CrowdSec $(cs version 2>/dev/null | sed -n 's/^version: //p'), written by: scripts/crowdsec-lab.sh <crowdsec root> capture <this folder>" > "$arg/commands.txt"
  out version.txt version
  out decisions-none.csv decisions list --all --limit=0 -o raw
  quiet decisions add -i 203.0.113.48 -d 4h -R "crowdsecurity/http-probing"
  quiet decisions add -r 198.51.100.0/28 -d 24h -R 'Repeated, "quoted" reason'
  quiet decisions add -i 2001:db8:4c::17 -d 1h -t captcha -R "bad bot"
  out decisions.csv decisions list --all --limit=0 -o raw
  get stream-startup.json '&startup=true'
  quiet decisions delete -i 203.0.113.48
  quiet decisions add -i 192.0.2.71 -d 1h -R manual; sleep 1
  get stream-delta.json ''; sleep 1
  get stream-idle.json ''
  # Everything unusual: two bans of one address, a network as "ip", other scopes,
  # made by others, simulated, and an import of which one ban has ended.
  quiet decisions add -i 203.0.113.5 -d 4h -R longer
  quiet decisions add -i 203.0.113.5 -d 1h -R shorter
  quiet decisions add --scope ip --value 198.51.100.64/26 -d 2h -R "network as ip"
  quiet decisions add --scope country --value FR -d 2h -R country
  quiet decisions add --scope as --value 64496 -d 2h -R as
  quiet decisions add --scope username --value a:b -d 2h -R "own scope"
  alert CAPI 192.0.2.101 4 false; alert lists 192.0.2.102 4 false; alert crowdsec 192.0.2.103 4 true
  printf 'duration,scope,value,reason\n4h,ip,192.0.2.110,import\n4h,ip,192.0.2.111,import\n' | cs decisions import -i - --format csv >/dev/null 2>&1
  quiet decisions delete -i 192.0.2.110; sleep 1
  out decisions-mixed.csv decisions list --all --limit=0 -o raw
  get stream-mixed.json '&startup=true'
  quiet decisions delete --id 5; sleep 1
  get stream-one-of-two.json ''
  out allowlists-none.json allowlists list -o json
  quiet allowlists create family -d "Home and family"
  quiet allowlists create empty -d ""
  quiet allowlists add family 192.0.2.0/29 198.51.100.7 -d "Home"
  out allowlists.json allowlists list -o json
  out allowlist-listed.txt allowlists add -- family 192.0.2.0/29
  err allowlist-exists.txt allowlists create --description=x -- family
  err allowlist-missing.txt allowlists add -- nobody 192.0.2.1
  out bouncers.json bouncers list -o json
  quiet bouncers delete manager
  out bouncers-none.json bouncers list -o json
  sed -i "s#$w#/lab#g" "$arg"/*; ls -l "$arg"
else
  n=${arg:-100000}
  python3 -Ic "
import random
random.seed(1); print('duration,scope,value')
for i in random.sample(range(1<<24,200<<24),$n): print(f'24h,ip,{i>>24}.{i>>16&255}.{i>>8&255}.{i&255}')" > ips.csv
  cs decisions import -i ips.csv --batch 1000 >/dev/null 2>&1
  t() { curl -fsS -H "X-Api-Key: $key" -o /dev/null -w "$1: %{time_total} s, %{size_download} bytes\n" "http://127.0.0.1:$port/v1/decisions/stream?dedup=false&scopes=ip,range,country,as$2"; }
  m() { local l=$1; shift; python3 -Ic "
import resource,subprocess,sys,time
t=time.time(); p=subprocess.Popen(sys.argv[2:],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL); n=0
while b:=p.stdout.read(65536): n+=len(b)
p.wait(); print(f'{sys.argv[1]}: {time.time()-t:.2f} s, {n} bytes, {resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss//1024} MB peak')" "$l" "$root/usr/local/bin/cscli" -c "$w/etc/config.yaml" "$@"; }
  echo "$n bans"; t "stream, everything" '&startup=true'; t "stream, nothing new" ''
  m "cscli, everything, raw" decisions list -l 0 -o raw; m "cscli, everything, json" decisions list -l 0 -o json; sleep 4; m "cscli, last 3 s, raw" decisions list --since 3s -o raw
  awk '/VmRSS|VmHWM/{print "CrowdSec "$1,$2/1024" MB"}' "/proc/$pid/status"
fi
