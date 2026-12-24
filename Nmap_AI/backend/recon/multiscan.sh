#!/usr/bin/env bash
# NetScan AI - multi-tool recon
#
# Runs every scanner that is installed, then merges and de-duplicates the results:
#   discovery : naabu, rustscan, masscan        (which ports are open, in parallel)
#   fingerprint: nmap -sV on only those ports   (service + version + CPE)
#   web       : httpx                            (title, status, server, tech)
#   vulns     : nuclei            (-v, opt-in)   (sends real payloads, only with permission)
#   subdomains: subfinder + dnsx  (-s, opt-in)   (for domain targets)
#   passive   : Shodan host API + optional search query (needs SHODAN_API_KEY)
#
# Output: <outdir>/raw/*   every tool's raw output
#         <outdir>/aggregated.json   merged result (same shape as the web app's "multi" scan)
#         <outdir>/report.txt        readable table
#
# Only scan systems you own or are allowed to test.

set -uo pipefail

usage() {
  cat <<EOF
usage: $0 -t <target> [-o outdir] [-f] [-v] [-s] [-q "shodan query"] [-x tool,tool]

  -t  target: IP, host name or CIDR (masscan needs an IP or CIDR)
  -o  output directory (default: ./recon-<target>-<time>)
  -f  full port range 1-65535 (default: top ~1000 ports)
  -v  run nuclei against the web services found (active vulnerability checks)
  -s  enumerate subdomains with subfinder and resolve them with dnsx (domain targets)
  -q  extra Shodan search query, e.g. 'ssl.cert.subject.cn:example.com' (uses query credits)
  -x  skip these tools, e.g. -x masscan,rustscan

Environment: SHODAN_API_KEY, NAABU_RATE (1000), MASSCAN_RATE (1000),
             HTTPX_BIN / NAABU_BIN / ... to point at a specific binary.
EOF
  exit 1
}

TARGET="" OUT="" FULL=0 VULN=0 SUBS=0 SHODAN_QUERY="" SKIP=""
while getopts "t:o:fvsq:x:h" opt; do
  case $opt in
    t) TARGET=$OPTARG ;;
    o) OUT=$OPTARG ;;
    f) FULL=1 ;;
    v) VULN=1 ;;
    s) SUBS=1 ;;
    q) SHODAN_QUERY=$OPTARG ;;
    x) SKIP=",$OPTARG," ;;
    *) usage ;;
  esac
done
[[ -z $TARGET ]] && usage
if [[ ! $TARGET =~ ^[A-Za-z0-9.:/-]{1,253}$ ]]; then
  echo "Target must be an IP, host name or CIDR." >&2; exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Load SHODAN_API_KEY from Nmap_AI/.env or backend/.env when it is not already set
if [[ -z ${SHODAN_API_KEY:-} ]]; then
  for f in "$HERE/../../.env" "$HERE/../.env"; do
    if [[ -f $f ]]; then
      k=$(grep -E '^SHODAN_API_KEY=' "$f" | tail -n1 | cut -d= -f2- | tr -d '"'"'"' \r')
      [[ -n $k ]] && SHODAN_API_KEY=$k && break
    fi
  done
fi

OUT=${OUT:-"./recon-${TARGET//[^A-Za-z0-9.-]/_}-$(date +%Y%m%d-%H%M%S)"}
RAW="$OUT/raw"
mkdir -p "$RAW"
RUNS="$OUT/tool_runs.tsv"
: > "$RUNS"

NAABU=${NAABU_BIN:-naabu} RUSTSCAN=${RUSTSCAN_BIN:-rustscan} MASSCAN=${MASSCAN_BIN:-masscan}
NMAP=${NMAP_BIN:-nmap} HTTPX=${HTTPX_BIN:-httpx} NUCLEI=${NUCLEI_BIN:-nuclei}
SUBFINDER=${SUBFINDER_BIN:-subfinder} DNSX=${DNSX_BIN:-dnsx}

COMMON_PORTS="21-23,25,53,80,81,88,110,111,135,139,143,389,443,445,465,500,514,587,593,631,636,873,993,995,1080,1194,1433,1521,1723,1883,2049,2082,2083,2181,2375,2376,3000,3128,3306,3389,4443,4848,5000,5432,5601,5672,5900,5985,5986,6379,6443,7001,7443,8000,8008,8080-8091,8161,8443,8500,8888,9000,9090,9092,9200,9300,9443,10000,10250,11211,15672,27017,50000"

c_ok=$'\e[32m' c_warn=$'\e[33m' c_dim=$'\e[2m' c_off=$'\e[0m'
log()  { echo "${c_dim}[$(date +%H:%M:%S)]${c_off} $*" >&2; }
note() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >> "$RUNS"; }

skipped() { [[ $SKIP == *",$1,"* ]]; }
have() {
  local name=$1 bin=$2
  if skipped "$name"; then note "$name" "skipped" 0 "skipped with -x"; return 1; fi
  if ! command -v "$bin" >/dev/null 2>&1; then
    log "${c_warn}$name not installed, skipping${c_off}"; note "$name" "not installed" 0; return 1
  fi
  # Kali's python httpx clashes with ProjectDiscovery's httpx
  if [[ $name == httpx ]] && ! "$bin" -version 2>&1 | grep -qi projectdiscovery; then
    log "${c_warn}'$bin' is not ProjectDiscovery httpx (set HTTPX_BIN), skipping${c_off}"; note httpx "not installed" 0 "wrong httpx binary"; return 1
  fi
  return 0
}

# timed <name> <cmd...>   runs a command and records status + seconds
timed() {
  local name=$1; shift
  local t0=$SECONDS
  "$@" 2>>"$OUT/errors.log"
  local rc=$?
  local dt=$((SECONDS - t0))
  if [[ $rc -eq 0 ]]; then note "$name" ok "$dt"; log "${c_ok}$name done${c_off} (${dt}s)"
  else note "$name" error "$dt" "exit code $rc, see errors.log"; log "${c_warn}$name exited with $rc${c_off} (${dt}s)"; fi
  return $rc
}

# Resolve IPs (masscan and Shodan want IPs)
IPS=""
if [[ $TARGET =~ ^[0-9.]+$ || $TARGET == *:* ]]; then IPS=$TARGET
elif [[ $TARGET != */* ]]; then
  IPS=$( (getent ahosts "$TARGET" 2>/dev/null || true) | awk '{print $1}' | grep -E '^[0-9.]+$' | sort -u | paste -sd, -)
fi

log "Target: $TARGET ${IPS:+(resolves to $IPS)}  ->  $OUT"

# ---- 0) subdomains (opt-in) ---------------------------------------------------------
SCAN_LIST="$OUT/targets.txt"
echo "$TARGET" > "$SCAN_LIST"
if [[ $SUBS -eq 1 && $TARGET =~ [A-Za-z] && $TARGET != */* ]]; then
  if have subfinder "$SUBFINDER"; then
    timed subfinder "$SUBFINDER" -d "$TARGET" -silent -o "$RAW/subfinder.txt" >/dev/null
    if [[ -s $RAW/subfinder.txt ]] && have dnsx "$DNSX"; then
      timed dnsx "$DNSX" -l "$RAW/subfinder.txt" -a -resp -json -silent -o "$RAW/dnsx.jsonl" >/dev/null
      # only names that resolve are worth scanning
      grep -o '"host":"[^"]*"' "$RAW/dnsx.jsonl" | cut -d'"' -f4 | sort -u >> "$SCAN_LIST"
      sort -u -o "$SCAN_LIST" "$SCAN_LIST"
      log "$(($(wc -l < "$SCAN_LIST") - 1)) resolving subdomains added"
    fi
  fi
fi

# ---- 1) discovery, in parallel --------------------------------------------------------
pids=()
if have naabu "$NAABU"; then
  if [[ $FULL -eq 1 ]]; then NAABU_PORTS=(-p -); else NAABU_PORTS=(-top-ports 1000); fi
  timed naabu "$NAABU" -list "$SCAN_LIST" -json -silent "${NAABU_PORTS[@]}" -rate "${NAABU_RATE:-1000}" -o "$RAW/naabu.jsonl" >/dev/null &
  pids+=($!)
fi
if have rustscan "$RUSTSCAN"; then
  if [[ $FULL -eq 1 ]]; then RS_PORTS=(-r 1-65535); else RS_PORTS=(--top); fi
  timed rustscan "$RUSTSCAN" -a "$(paste -sd, "$SCAN_LIST")" -g --ulimit 5000 "${RS_PORTS[@]}" > "$RAW/rustscan.txt" &
  pids+=($!)
fi
if have masscan "$MASSCAN"; then
  MASS_TARGET=$IPS; [[ $TARGET == */* ]] && MASS_TARGET=$TARGET
  if [[ -z $MASS_TARGET ]]; then note masscan skipped 0 "needs an IP or CIDR"
  elif [[ $EUID -ne 0 ]]; then log "${c_warn}masscan needs root, skipping (run with sudo)${c_off}"; note masscan skipped 0 "needs root"
  else
    if [[ $FULL -eq 1 ]]; then MP="1-65535"; else MP=$COMMON_PORTS; fi
    timed masscan "$MASSCAN" "$MASS_TARGET" -p"$MP" --rate "${MASSCAN_RATE:-1000}" --wait 3 -oJ "$RAW/masscan.json" >/dev/null &
    pids+=($!)
  fi
fi
[[ ${#pids[@]} -gt 0 ]] && wait "${pids[@]}"

# Union of open ports and live IPs from all discovery tools
PORTS=$(
  {
    [[ -f $RAW/naabu.jsonl ]] && grep -o '"port":[{]*[^,}]*' "$RAW/naabu.jsonl" | grep -oE '[0-9]+$'
    [[ -f $RAW/rustscan.txt ]] && grep -oE '\[[0-9, ]*\]' "$RAW/rustscan.txt" | tr -d '[] ' | tr , '\n'
    [[ -f $RAW/masscan.json ]] && grep -oE '"port": ?[0-9]+' "$RAW/masscan.json" | grep -oE '[0-9]+'
  } 2>/dev/null | grep -E '^[0-9]+$' | sort -n -u | paste -sd, -
)
LIVE=$(
  {
    [[ -f $RAW/naabu.jsonl ]] && grep -oE '"ip":"[^"]+"' "$RAW/naabu.jsonl" | cut -d'"' -f4
    [[ -f $RAW/rustscan.txt ]] && grep -oE '^[0-9a-fA-F.:]+ ->' "$RAW/rustscan.txt" | awk '{print $1}'
    [[ -f $RAW/masscan.json ]] && grep -oE '"ip": ?"[^"]+"' "$RAW/masscan.json" | cut -d'"' -f4
  } 2>/dev/null | sort -u
)
log "Discovery: $(echo -n "$LIVE" | grep -c . || true) live host(s), ports: ${PORTS:-none}"

# ---- 2) nmap on just those ports --------------------------------------------------------
if have nmap "$NMAP"; then
  if [[ -n $PORTS && -n $LIVE ]]; then
    # shellcheck disable=SC2086
    timed nmap "$NMAP" -sV --version-light -Pn -T4 -p "$PORTS" -oX "$RAW/nmap.xml" $LIVE >/dev/null
  else
    if [[ $FULL -eq 1 ]]; then NP=(-p-); else NP=(--top-ports 1000); fi
    timed nmap "$NMAP" -sV --version-light -Pn -T4 "${NP[@]}" -oX "$RAW/nmap.xml" -iL "$SCAN_LIST" >/dev/null
  fi
fi

# ---- 3) httpx on every open port ----------------------------------------------------------
HTTP_IN="$OUT/http_targets.txt"
: > "$HTTP_IN"
if [[ -f $RAW/nmap.xml ]]; then
  # host:port for every open TCP port nmap confirmed
  awk '/<address addr=/{match($0,/addr="[^"]+"/); ip=substr($0,RSTART+6,RLENGTH-7)}
       /<port protocol="tcp"/{match($0,/portid="[0-9]+"/); p=substr($0,RSTART+8,RLENGTH-9)}
       /<state state="open"/{if(ip!="" && p!="") print ip":"p}' "$RAW/nmap.xml" >> "$HTTP_IN"
fi
if [[ -n $PORTS ]]; then
  while read -r h; do for p in ${PORTS//,/ }; do echo "$h:$p"; done; done < "$SCAN_LIST" >> "$HTTP_IN"
fi
sort -u -o "$HTTP_IN" "$HTTP_IN"
if [[ -s $HTTP_IN ]] && have httpx "$HTTPX"; then
  timed httpx "$HTTPX" -l "$HTTP_IN" -json -silent -title -status-code -tech-detect -web-server -ip -no-color -timeout 8 -o "$RAW/httpx.jsonl" >/dev/null
fi

# ---- 4) nuclei (opt-in) ----------------------------------------------------------------------
if [[ $VULN -eq 1 && -s $RAW/httpx.jsonl ]] && have nuclei "$NUCLEI"; then
  grep -oE '"url":"[^"]+"' "$RAW/httpx.jsonl" | cut -d'"' -f4 | sort -u > "$OUT/web_urls.txt"
  timed nuclei "$NUCLEI" -l "$OUT/web_urls.txt" -jsonl -silent -no-color -severity low,medium,high,critical -rate-limit 50 -o "$RAW/nuclei.jsonl" >/dev/null
fi

# ---- 5) Shodan -----------------------------------------------------------------------------
if skipped shodan; then note shodan skipped 0 "skipped with -x"
elif [[ -z ${SHODAN_API_KEY:-} ]]; then
  log "${c_warn}SHODAN_API_KEY not set, skipping Shodan${c_off}"; note shodan skipped 0 "SHODAN_API_KEY not set"
else
  t0=$SECONDS; n=0
  for ip in $( { echo "$LIVE"; echo "${IPS//,/$'\n'}"; } | grep -E '^[0-9.]+$' | sort -u | head -n "${SHODAN_MAX_HOSTS:-16}"); do
    # private ranges are not on Shodan
    [[ $ip =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.) ]] && continue
    code=$(curl -s -o "$RAW/shodan-host-$ip.json" -w '%{http_code}' "https://api.shodan.io/shodan/host/$ip?key=$SHODAN_API_KEY")
    [[ $code != 200 ]] && rm -f "$RAW/shodan-host-$ip.json"
    n=$((n + 1)); sleep 1
  done
  if [[ -n $SHODAN_QUERY ]]; then
    curl -s -G "https://api.shodan.io/shodan/host/search" --data-urlencode "key=$SHODAN_API_KEY" \
      --data-urlencode "query=$SHODAN_QUERY" -o "$RAW/shodan-search.json"
  fi
  note shodan ok $((SECONDS - t0)) "$n host lookup(s)${SHODAN_QUERY:+ + search}"
  log "${c_ok}shodan done${c_off}"
fi

# ---- 6) aggregate -----------------------------------------------------------------------------
log "Aggregating..."
node "$HERE/cli.js" "$OUT" "$TARGET"
log "Saved $OUT/aggregated.json and $OUT/report.txt"
