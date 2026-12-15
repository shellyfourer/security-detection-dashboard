# Shared helpers for the test scripts. Source this file; do not run it.

# Start ./build/<name> in the background, its output going to <logfile>,
# and wait until it answers on <port>.
start_server() { # name port logfile
  ./build/"$1" </dev/null >"$3" 2>&1 &
  for _ in $(seq 50); do
    curl -s -o /dev/null "http://127.0.0.1:$2/" && return 0
    sleep 0.1
  done
  echo "could not start $1" >&2
  exit 1
}

# Stop the most recently started background server.
stop_server() {
  kill "$!" 2>/dev/null || true
  wait "$!" 2>/dev/null || true
}

# Make text safe for one Markdown table cell.
cell() { sed -e 's/|/\\|/g' -e 's/`/\\`/g' | awk 'NR>1{printf "<br>"} {printf "%s", $0}'; }
