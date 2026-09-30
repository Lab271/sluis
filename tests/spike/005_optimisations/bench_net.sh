#!/usr/bin/env bash
# Spike 005 (issue #17): what the network and the protocols cost, measured
# straight against the real registries with curl and openssl. Raw output goes
# to data/net_*; analyze.py reads it. Polite: a User-Agent that says who we
# are, one request per second, a handful of requests per measurement.
set -euo pipefail
cd "$(dirname "$0")"
UA="sluis-spike-005 (https://github.com/iheitlager/sluis)"
D=data
mkdir -p $D
SCRATCH=${SCRATCH:-$(mktemp -d)}
N=${N:-6}
FMT='%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{num_connects} %{http_version} %{size_download} %{response_code}'
nap() { sleep 1; }

echo "curl: $(curl -V | head -1)" > $D/net_env.txt
echo "date: $(date -u +%FT%TZ)" >> $D/net_env.txt
echo "uname: $(uname -srm)" >> $D/net_env.txt
echo "openssl: $(openssl version)" >> $D/net_env.txt

# 1. Cold versus warm connection: one curl process fetches the same URL twice,
#    so the second request reuses the connection (num_connects 0).
#    variant: h2 (default, ALPN), h1 (--http1.1, what layer 1 speaks today),
#    tls12 (--tls-max 1.2 --http1.1).
: > $D/net_conn.tsv
echo "host variant iter phase namelookup connect appconnect starttransfer total num_connects http_version size code" > $D/net_conn.tsv
for target in "index.crates.io https://index.crates.io/config.json" \
              "registry.npmjs.org https://registry.npmjs.org/ms"; do
  set -- $target; host=$1; url=$2
  extra=()
  [ "$host" = registry.npmjs.org ] && extra=(-H 'Accept: application/vnd.npm.install-v1+json')
  for variant in h2 h1 tls12; do
    case $variant in
      h2) opts=();;
      h1) opts=(--http1.1);;
      tls12) opts=(--http1.1 --tls-max 1.2);;
    esac
    for i in $(seq 1 $N); do
      out=$(curl -sS -A "$UA" "${opts[@]}" "${extra[@]}" -o /dev/null -w "$FMT\n" "$url" --next -sS -A "$UA" "${opts[@]}" "${extra[@]}" -o /dev/null -w "$FMT\n" "$url")
      echo "$out" | awk -v h=$host -v v=$variant -v i=$i 'NR==1{p="cold"} NR==2{p="warm"} {print h, v, i, p, $0}' >> $D/net_conn.tsv
      nap
    done
  done
done

# 2. TLS facts: version, cipher, certificate key type, OCSP stapling, session
#    resumption (openssl s_client -reconnect, five resumption attempts).
for host in index.crates.io static.crates.io registry.npmjs.org; do
  {
    echo "### $host tls1.3 -reconnect"
    echo | openssl s_client -connect $host:443 -servername $host -reconnect -status 2>&1 \
      | egrep -i 'Protocol|Cipher|Server public key|Peer signature|Reused|New,|OCSP|Verification|ALPN|Session-ID:|TLS session ticket' || true
    echo "### $host tls1.2 -reconnect"
    echo | openssl s_client -connect $host:443 -servername $host -tls1_2 -reconnect 2>&1 \
      | egrep -i 'Protocol|Cipher|Reused|New,|Session-ID:|TLS session ticket' || true
    echo "### $host certificate"
    echo | openssl s_client -connect $host:443 -servername $host 2>/dev/null | openssl x509 -noout -subject -issuer -dates -text 2>/dev/null \
      | egrep -i 'subject:|issuer:|Not After|Public Key Algorithm|ASN1 OID|NIST CURVE|Public-Key' || true
  } >> $D/net_tls.txt 2>&1
  nap
done

# 2b. Resumption with a saved session (what a client that keeps its tickets
#     would get on a new connection), TLS 1.3 and 1.2, and whether the server
#     offers 0-RTT early data (max_early_data in the ticket).
for host in index.crates.io static.crates.io registry.npmjs.org; do
  for v in tls1_3 tls1_2; do
    {
      echo "### $host $v saved-session"
      echo | openssl s_client -connect $host:443 -servername $host -$v -sess_out "$SCRATCH/sess.$host.$v" 2>&1 | egrep -i 'Protocol  :|Max Early Data|New,' || true
      sleep 1
      echo | openssl s_client -connect $host:443 -servername $host -$v -sess_in "$SCRATCH/sess.$host.$v" 2>&1 | egrep -i 'Reused|New,|Early data|Protocol  :' || true
    } >> $D/net_resume.txt 2>&1
    sleep 1
  done
done

# 3. Response headers that decide caching, compression and HTTP/3.
for u in https://index.crates.io/it/oa/itoa https://static.crates.io/crates/itoa/itoa-1.0.18.crate \
         https://registry.npmjs.org/ms https://registry.npmjs.org/ms/-/ms-2.1.3.tgz; do
  echo "### $u" >> $D/net_headers.txt
  curl -sS -A "$UA" -H 'Accept-Encoding: gzip, br, zstd' --raw -D - -o /dev/null "$u" >> $D/net_headers.txt
  nap
done
echo "### npm corgi" >> $D/net_headers.txt
curl -sS -A "$UA" -H 'Accept: application/vnd.npm.install-v1+json' -H 'Accept-Encoding: gzip' --raw -D - -o /dev/null https://registry.npmjs.org/ms >> $D/net_headers.txt
# HTTP/3 check: curl here has no HTTP/3, so only the advertisement is recorded.
{ echo "http3 support in this curl:"; curl -V | grep -c -i http3 || true; } >> $D/net_env.txt

# 4. Transfer sizes by content coding. --raw: no decoding, size_download is
#    what crossed the wire. Bodies stay in the scratch directory; only sizes
#    and timings are evidence.
echo "object variant requested coding size total_time code" > $D/net_sizes.tsv
fetch_size() { # object variant url accept coding
  local out
  out=$(curl -sS -A "$UA" --raw -H "Accept: $4" -H "Accept-Encoding: $5" -o "$SCRATCH/$1.$2.$5.body" -D "$SCRATCH/$1.$2.$5.hdr" -w '%{size_download} %{time_total} %{response_code}' "$3")
  local enc; enc=$( { grep -i '^content-encoding' "$SCRATCH/$1.$2.$5.hdr" || true; } | tr -d '\r' | awk '{print $2}')
  echo "$1 $2 $5 ${enc:-identity} $out" >> $D/net_sizes.tsv
  nap
}
for coding in identity gzip br zstd; do
  fetch_size index_tokio full https://index.crates.io/to/ki/tokio '*/*' $coding
  fetch_size packument_typescript full https://registry.npmjs.org/typescript 'application/json' $coding
  fetch_size packument_typescript corgi https://registry.npmjs.org/typescript 'application/vnd.npm.install-v1+json' $coding
done
cp "$SCRATCH/packument_typescript.full.identity.body" "$SCRATCH/packument.json"
cp "$SCRATCH/packument_typescript.corgi.identity.body" "$SCRATCH/corgi.json"
cp "$SCRATCH/index_tokio.full.identity.body" "$SCRATCH/index_tokio.jsonl"
python3 analyze.py --breakdown "$SCRATCH/packument.json" "$SCRATCH/corgi.json" "$SCRATCH/index_tokio.jsonl" > $D/net_packument_breakdown.json

# Storage at rest: what the identity bodies compress to locally.
echo "object level tool bytes" > $D/net_atrest.tsv
for f in packument.json index_tokio.jsonl corgi.json; do
  echo "$f raw raw $(wc -c < "$SCRATCH/$f" | tr -d ' ')" >> $D/net_atrest.tsv
  echo "$f gzip-6 gzip $(gzip -6 -c "$SCRATCH/$f" | wc -c | tr -d ' ')" >> $D/net_atrest.tsv
  echo "$f zstd-3 zstd $(zstd -3 -c -q "$SCRATCH/$f" | wc -c | tr -d ' ')" >> $D/net_atrest.tsv
  echo "$f zstd-19 zstd $(zstd -19 -c -q "$SCRATCH/$f" | wc -c | tr -d ' ')" >> $D/net_atrest.tsv
  echo "$f brotli-5 brotli $(brotli -q 5 -c "$SCRATCH/$f" | wc -c | tr -d ' ')" >> $D/net_atrest.tsv
done

# 5. Conditional requests on a warm connection: 200 (full body) versus 304.
echo "object phase iter total_time size code" > $D/net_conditional.tsv
cond() { # object url accept
  local etag
  etag=$(curl -sS -A "$UA" -H "Accept: $3" -H 'Accept-Encoding: gzip' --raw -D - -o /dev/null "$2" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
  nap
  for i in $(seq 1 $N); do
    out=$(curl -sS -A "$UA" -H "Accept: $3" -H 'Accept-Encoding: gzip' --raw -o /dev/null -w '%{time_total} %{size_download} %{response_code}\n' "$2" \
      --next -sS -A "$UA" -H "Accept: $3" -H 'Accept-Encoding: gzip' -H "If-None-Match: $etag" --raw -o /dev/null -w '%{time_total} %{size_download} %{response_code}\n' "$2")
    echo "$out" | awk -v o=$1 -v i=$i 'NR==1{p="full"} NR==2{p="conditional"} {print o, p, i, $0}' >> $D/net_conditional.tsv
    nap
  done
}
cond index_tokio https://index.crates.io/to/ki/tokio '*/*'
cond packument_typescript_corgi https://registry.npmjs.org/typescript 'application/vnd.npm.install-v1+json'
# 6. Fan-out: six index files (what one cargo resolve asks for at once) over
#    (a) one HTTP/2 connection, multiplexed, (b) HTTP/1.1 on parallel new
#    connections (what a pooled HTTP/1.1 client does when the pool is empty),
#    (c) HTTP/1.1 one after another on one kept-alive connection. Wall time of
#    the whole curl run, including its own start-up.
echo "mode iter wall_ms requests" > $D/net_fanout.tsv
CRATES="https://index.crates.io/se/rd/serde https://index.crates.io/sy/n/syn https://index.crates.io/qu/ot/quote https://index.crates.io/pr/oc/proc-macro2 https://index.crates.io/un/ic/unicode-ident https://index.crates.io/li/bc/libc"
for i in $(seq 1 3); do
  for mode in h2-multiplexed h1-parallel h1-sequential-keepalive; do
    case $mode in
      h2-multiplexed) opts=(--parallel --parallel-max 6 --http2);;
      h1-parallel) opts=(--parallel --parallel-max 6 --http1.1);;
      h1-sequential-keepalive) opts=(--http1.1);;
    esac
    t0=$(python3 -c 'import time; print(time.time())')
    args=(); for u in $CRATES; do args+=(-o /dev/null "$u"); done
    curl -sS -A "$UA" "${opts[@]}" "${args[@]}"
    t1=$(python3 -c 'import time; print(time.time())')
    echo "$mode $i $(python3 -c "print(round(($t1 - $t0) * 1000, 1))") 6" >> $D/net_fanout.tsv
    nap
  done
done

# 7. Answers for names that don't exist (negative answers), warm connection.
echo "object iter total_time size code" > $D/net_negative.tsv
for i in $(seq 1 $N); do
  for pair in "index_unknown_crate https://index.crates.io/sl/ui/sluis-spike-005-does-not-exist" \
              "npm_unknown_package https://registry.npmjs.org/sluis-spike-005-does-not-exist"; do
    set -- $pair
    curl -sS -A "$UA" -o /dev/null -w "$1 $i %{time_total} %{size_download} %{response_code}\n" "$2" >> $D/net_negative.tsv
    nap
  done
done
echo "net done"
