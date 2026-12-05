#!/usr/bin/env bash
set -Eeuo pipefail
MYSQL_BIN="${MYSQL_BIN:-mariadb}"
ROOT_USER="${ROOT_USER:-root}"
NODE1_HOST="${NODE1_HOST:-127.0.0.1}"
NODE1_PORT="${NODE1_PORT:-13306}"
NODE2_HOST="${NODE2_HOST:-127.0.0.1}"
NODE2_PORT="${NODE2_PORT:-13307}"
NODE1_ROOT_PASSWORD="${NODE1_ROOT_PASSWORD:?missing NODE1_ROOT_PASSWORD}"
NODE2_ROOT_PASSWORD="${NODE2_ROOT_PASSWORD:?missing NODE2_ROOT_PASSWORD}"
ATTACKER_PASSWORD="${ATTACKER_PASSWORD:-EventTOI-Probe-OnlyChangeMe-2026}"
RUN_ID="$(date +%Y%m%d%H%M%S)_$$"
ATTACKER_USER="ev_toi_${RUN_ID}"
SRC_DB="ev_toi_src_${RUN_ID}"
DST_DB="ev_toi_dst_${RUN_ID}"
EVENT="event_acl_order_probe"
CONTROL="event_acl_order_control"
fail(){ echo "FAIL: $*" >&2; exit 1; }
n1(){ MYSQL_PWD="$NODE1_ROOT_PASSWORD" "$MYSQL_BIN" --protocol=tcp -h "$NODE1_HOST" -P "$NODE1_PORT" -u "$ROOT_USER" --batch --raw "$@"; }
n2(){ MYSQL_PWD="$NODE2_ROOT_PASSWORD" "$MYSQL_BIN" --protocol=tcp -h "$NODE2_HOST" -P "$NODE2_PORT" -u "$ROOT_USER" --batch --raw "$@"; }
atk(){ MYSQL_PWD="$ATTACKER_PASSWORD" "$MYSQL_BIN" --protocol=tcp -h "$NODE1_HOST" -P "$NODE1_PORT" -u "$ATTACKER_USER" --batch --raw "$@"; }
waitsql(){ local fn="$1" q="$2" want="$3" got; for _ in $(seq 1 50); do got="$($fn -N -e "$q")"; [[ "$got" == "$want" ]] && return 0; sleep 1; done; return 1; }
v(){ local fn="$1" var="$2"; $fn -N -e "SHOW GLOBAL STATUS LIKE '$var'" | awk 'NR==1{print $2}'; }
for fn in n1 n2; do
  size="$(v "$fn" wsrep_cluster_size)"
  state="$(v "$fn" wsrep_local_state_comment)"
  echo "$fn cluster_size=$size state=$state"
  [[ "$size" =~ ^[0-9]+$ && "$size" -ge 2 && "$state" == Synced ]] || fail "$fn is not a Synced 2+ node cluster"
done
s1="$(n1 -N -e 'SELECT @@GLOBAL.event_scheduler')"
s2="$(n2 -N -e 'SELECT @@GLOBAL.event_scheduler')"
restore(){ case "$s1" in ON|OFF) n1 -e "SET GLOBAL event_scheduler=$s1" >/dev/null 2>&1 || true;; esac; case "$s2" in ON|OFF) n2 -e "SET GLOBAL event_scheduler=$s2" >/dev/null 2>&1 || true;; esac; }
trap restore EXIT
[[ "$s1" == DISABLED ]] || n1 -e 'SET GLOBAL event_scheduler=OFF'
[[ "$s2" == DISABLED ]] || n2 -e 'SET GLOBAL event_scheduler=OFF'
echo "scheduler_original_node1=$s1 node2=$s2"
collision="$(n1 -N -e "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name IN ('$SRC_DB','$DST_DB')")"
[[ "$collision" == 0 ]] || fail "generated schema collision"
n1 -e "CREATE DATABASE $SRC_DB; CREATE DATABASE $DST_DB;"
n1 -e "CREATE EVENT $SRC_DB.$EVENT ON SCHEDULE AT '2099-01-01 00:00:00' DISABLE DO SET @ev_toi_probe=1;"
n1 -e "CREATE USER '$ATTACKER_USER'@'%' IDENTIFIED BY '$ATTACKER_PASSWORD'; GRANT EVENT ON $SRC_DB.* TO '$ATTACKER_USER'@'%';"
waitsql n2 "SELECT COUNT(*) FROM mysql.event WHERE db='$SRC_DB' AND name='$EVENT'" 1 || fail "source event not replicated"
echo "ATTACKER_DB_GRANTS:"
n1 -e "SELECT Db,Event_priv FROM mysql.db WHERE User='$ATTACKER_USER' AND Host='%' ORDER BY Db"
destgrant="$(n1 -N -e "SELECT COUNT(*) FROM mysql.db WHERE User='$ATTACKER_USER' AND Host='%' AND Db='$DST_DB' AND Event_priv='Y'")"
[[ "$destgrant" == 0 ]] || fail "attacker unexpectedly has destination EVENT"
echo "BEFORE_NODE1:"; n1 -e "SELECT db,name,definer,status,originator FROM mysql.event WHERE name IN ('$EVENT','$CONTROL') ORDER BY db,name"
echo "BEFORE_NODE2:"; n2 -e "SELECT db,name,definer,status,originator FROM mysql.event WHERE name IN ('$EVENT','$CONTROL') ORDER BY db,name"
set +e
out="$(atk -e "ALTER EVENT $SRC_DB.$EVENT RENAME TO $DST_DB.$EVENT" 2>&1)"
rc=$?
set -e
printf 'ATTACK_EXIT=%s\n%s\n' "$rc" "$out"
[[ "$rc" -ne 0 ]] || fail "originating node unexpectedly permitted rename"
for _ in $(seq 1 50); do
  n2src="$(n2 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$SRC_DB' AND name='$EVENT'")"
  n2dst="$(n2 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$DST_DB' AND name='$EVENT'")"
  [[ "$n2src" == 0 && "$n2dst" == 1 ]] && break
  sleep 1
done
n1src="$(n1 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$SRC_DB' AND name='$EVENT'")"
n1dst="$(n1 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$DST_DB' AND name='$EVENT'")"
n2src="$(n2 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$SRC_DB' AND name='$EVENT'")"
n2dst="$(n2 -N -e "SELECT COUNT(*) FROM mysql.event WHERE db='$DST_DB' AND name='$EVENT'")"
echo "NODE1_src=$n1src NODE1_dst=$n1dst"
echo "NODE2_src=$n2src NODE2_dst=$n2dst"
echo "AFTER_NODE1:"; n1 -e "SELECT db,name,definer,status,originator FROM mysql.event WHERE name='$EVENT' ORDER BY db"
echo "AFTER_NODE2:"; n2 -e "SELECT db,name,definer,status,originator FROM mysql.event WHERE name='$EVENT' ORDER BY db"
if [[ "$n1src" == 1 && "$n1dst" == 0 && "$n2src" == 0 && "$n2dst" == 1 ]]; then
  echo "NEGATIVE_DEST_ACL_RESULT=REPRODUCED"
else
  if [[ "$n1src" == 1 && "$n1dst" == 0 && "$n2src" == 1 && "$n2dst" == 0 ]]; then
    echo "NEGATIVE_DEST_ACL_RESULT=NOT_REPRODUCED"; exit 2
  fi
  fail "partial or unexpected event metadata state"
fi
n1 -e "GRANT EVENT ON $DST_DB.* TO '$ATTACKER_USER'@'%'; CREATE EVENT $SRC_DB.$CONTROL ON SCHEDULE AT '2099-01-01 00:00:00' DISABLE DO SET @ev_toi_control=1;"
waitsql n2 "SELECT COUNT(*) FROM mysql.event WHERE db='$SRC_DB' AND name='$CONTROL'" 1 || fail "positive-control event not replicated"
controlout="$(atk -e "ALTER EVENT $SRC_DB.$CONTROL RENAME TO $DST_DB.$CONTROL" 2>&1)" || fail "authorized positive control failed: $controlout"
waitsql n1 "SELECT COUNT(*) FROM mysql.event WHERE db='$DST_DB' AND name='$CONTROL'" 1 || fail "control not moved on Node 1"
waitsql n2 "SELECT COUNT(*) FROM mysql.event WHERE db='$DST_DB' AND name='$CONTROL'" 1 || fail "control not moved on Node 2"
echo "POSITIVE_CONTROL=PASS"
echo "RESULT=FULL_REPRODUCED_WITH_POSITIVE_CONTROL"
echo "TEST_OBJECTS_RETAINED src_db=$SRC_DB dst_db=$DST_DB user=$ATTACKER_USER"
