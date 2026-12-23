#!/bin/sh
# Switch the Taisclann lab's fake estate to a state: base, changed, removed or broken.
# Run from anywhere; it works in the taisclann folder. Needs only Docker.
set -e
STATE="${1:-base}"
cd "$(dirname "$0")/.."
COMPOSE="docker compose -f docker-compose.yml -f docker-compose.collector.yml -f docker-compose.lab.yml${LAB_EXTRA_COMPOSE:+ -f $LAB_EXTRA_COMPOSE}"

# Start the lab's services if they are not already running.
$COMPOSE up -d lab-mock lab-steampipe lab-neo4j

$COMPOSE run --rm lab-world "$STATE"

printf 'Loading the fake Steampipe tables'
for i in $(seq 1 30); do
  $COMPOSE exec -T lab-steampipe pg_isready -U steampipe -d steampipe >/dev/null 2>&1 && break
  printf '.'; sleep 2
done
$COMPOSE exec -T lab-steampipe psql -q -v ON_ERROR_STOP=1 -U steampipe -d steampipe -f /lab/run/steampipe.sql
echo ' done'

printf 'Loading the Cartography graph'
for i in $(seq 1 60); do
  $COMPOSE exec -T lab-neo4j cypher-shell -u neo4j -p lab-neo4j-password 'RETURN 1' >/dev/null 2>&1 && break
  printf '.'; sleep 2
done
$COMPOSE exec -T lab-neo4j cypher-shell -u neo4j -p lab-neo4j-password -f /lab/run/cartography.cypher >/dev/null
echo ' done'

echo "The lab is now '$STATE'. Run your connections (lab/collect.sh, or Run now in Discovery → Connections) to see Taisclann react."
