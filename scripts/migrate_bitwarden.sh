#!/usr/bin/env bash
set -euo pipefail

DEFAULT_RELAY="https://sync.kuropass.com"
DEFAULT_DB="${KUROPASS_DB:-$HOME/.kuropass/kuropass.db}"

EMAIL=""
EXPORT_FILE=""
RELAY="$DEFAULT_RELAY"
DB_PATH="$DEFAULT_DB"
LOCAL_ONLY=0

usage() {
  cat <<'EOF'
KuroPass 一键注册 & Bitwarden 零残留迁移脚本

用法:
  bash scripts/migrate_bitwarden.sh [选项]

选项:
  --email <EMAIL>    指定 KuroPass 邮箱（默认读取 Bitwarden 登录邮箱）
  --file <PATH>      直接导入已导出的 Bitwarden .json/.csv 文件（跳过 bw CLI）
  --relay <URL>      指定零知识同步中继地址（默认 https://sync.kuropass.com）
  --db <PATH>        指定 KuroPass 本地库路径（默认 ~/.kuropass/kuropass.db）
  --local-only       仅本地注册与导入，不注册/同步到云端中继
  -h, --help         显示此帮助信息
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --email)
      EMAIL="${2:-}"
      shift 2
      ;;
    --file)
      EXPORT_FILE="${2:-}"
      shift 2
      ;;
    --relay)
      RELAY="${2:-}"
      shift 2
      ;;
    --db)
      DB_PATH="${2:-}"
      shift 2
      ;;
    --local-only)
      LOCAL_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

RELAY="${RELAY%/}"

if [ -n "$EXPORT_FILE" ]; then
  case "$EXPORT_FILE" in
    "~/"*) EXPORT_FILE="$HOME/${EXPORT_FILE#\~/}" ;;
  esac
fi

KUROPASS_BIN="${KUROPASS_BIN:-$HOME/.local/bin/kuropass}"
if [ ! -x "$KUROPASS_BIN" ]; then
  if command -v kuropass >/dev/null 2>&1; then
    KUROPASS_BIN="$(command -v kuropass)"
  else
    echo "未找到 kuropass CLI ($KUROPASS_BIN)，请确认已构建或加入 PATH。" >&2
    exit 1
  fi
fi

BW_BIN="${BW_BIN:-}"
if [ -n "$EXPORT_FILE" ]; then
  if [ ! -f "$EXPORT_FILE" ] || [ ! -r "$EXPORT_FILE" ]; then
    echo "找不到或无法读取 Bitwarden 导出文件: $EXPORT_FILE" >&2
    exit 1
  fi
else
  if [ -z "$BW_BIN" ]; then
    BW_BIN="$(command -v bw || true)"
  fi
  if [ -z "$BW_BIN" ] || [ ! -x "$BW_BIN" ]; then
    echo "未找到 Bitwarden CLI (bw)，请先安装：brew install bitwarden-cli，或改用 --file <导出文件>" >&2
    exit 1
  fi
fi

TMP_DIR=""
KP_PW=""
KP_PW2=""
EXPORT_PASSWORD=""
OTP_CODE=""
BW_WAS_LOCKED=0

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
  unset BW_SESSION KUROPASS_MASTER_PASSWORD KP_PW KP_PW2 EXPORT_PASSWORD OTP_CODE || true
  if [ -z "$EXPORT_FILE" ] && [ -n "${BW_BIN:-}" ] && [ -x "${BW_BIN:-}" ]; then
    "$BW_BIN" lock >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

echo "============================================================"
echo "  KuroPass 零明文登录/注册 & Bitwarden 一键迁移"
echo "  （所有密码仅在本机终端内存输入，绝不落盘明文、不外泄）"
echo "============================================================"
echo

# -------------------- Phase 1/4: Bitwarden 来源检查 / 解锁与同步 --------------------
if [ -n "$EXPORT_FILE" ]; then
  echo "==> [1/4] 使用已导出的 Bitwarden 文件: $EXPORT_FILE"
  FILE_META="$(python3 -c 'import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8", errors="replace") as f:
    head = f.read(256).lstrip()
    if not head.startswith("{"):
        print("csv|0|0|0")
        sys.exit(0)
    f.seek(0)
    d = json.load(f)
enc = 1 if d.get("encrypted") else 0
pwp = 1 if d.get("passwordProtected") else 0
cnt = len(d.get("items") or []) if not enc else 0
print(f"json|{enc}|{pwp}|{cnt}")' "$EXPORT_FILE" 2>/dev/null || echo "unknown|0|0|0")"

  FILE_FMT="${FILE_META%%|*}"
  FILE_REST="${FILE_META#*|}"
  FILE_ENC="${FILE_REST%%|*}"
  FILE_REST2="${FILE_REST#*|}"
  FILE_PWP="${FILE_REST2%%|*}"
  FILE_CNT="${FILE_REST2#*|}"

  if [ "$FILE_FMT" = "json" ]; then
    if [ "$FILE_ENC" = "1" ] && [ "$FILE_PWP" = "0" ]; then
      echo "检测到账户绑定加密的 Bitwarden JSON（Account-restricted），无法在外部解密。" >&2
      echo "请在 Bitwarden 重新导出为「.json（未加密）」「.json（受密码保护）」或「.csv」。" >&2
      exit 1
    elif [ "$FILE_ENC" = "1" ] && [ "$FILE_PWP" = "1" ]; then
      echo "检测到受密码保护的 Bitwarden 加密备份。"
      printf "请输入 Bitwarden 导出文件密码（不会回显）: "
      read -r -s EXPORT_PASSWORD
      echo ""
    else
      echo "已识别明文 Bitwarden JSON（共 $FILE_CNT 条条目）。"
    fi
  elif [ "$FILE_FMT" = "csv" ]; then
    echo "已识别 Bitwarden CSV 导出文件。"
  else
    echo "无法解析 Bitwarden 导出文件（请确认为有效 .json 或 .csv）: $EXPORT_FILE" >&2
    exit 1
  fi

  if [ -z "$EMAIL" ]; then
    printf "请输入 KuroPass 账户邮箱: "
    read -r EMAIL
  fi
  if [ -z "$EMAIL" ]; then
    echo "邮箱不能为空。" >&2
    exit 1
  fi
  echo
else
  echo "==> [1/4] 检查并解锁本地 Bitwarden CLI"
  BW_STATUS_JSON="$("$BW_BIN" status 2>/dev/null || echo "{}")"
  BW_STATE="$(python3 -c 'import json,sys
try: d=json.loads(sys.argv[1]); print(d.get("status",""))
except Exception: print("")' "$BW_STATUS_JSON")"
  BW_EMAIL="$(python3 -c 'import json,sys
try: d=json.loads(sys.argv[1]); print(d.get("userEmail") or "")
except Exception: print("")' "$BW_STATUS_JSON")"

  if [ "$BW_STATE" = "unauthenticated" ] || [ -z "$BW_STATE" ]; then
    echo "当前 Bitwarden CLI 尚未登录，请先运行: bw login" >&2
    exit 1
  fi

  if [ -z "$EMAIL" ]; then
    if [ -n "$BW_EMAIL" ]; then
      printf "检测到 Bitwarden 登录邮箱为 %s，使用它作为 KuroPass 邮箱？直接回车确认或输入新邮箱: " "$BW_EMAIL"
      read -r INPUT_EMAIL
      if [ -n "$INPUT_EMAIL" ]; then
        EMAIL="$INPUT_EMAIL"
      else
        EMAIL="$BW_EMAIL"
      fi
    else
      printf "请输入要使用的 KuroPass 邮箱: "
      read -r EMAIL
    fi
  fi

  if [ -z "$EMAIL" ]; then
    echo "邮箱不能为空。" >&2
    exit 1
  fi

  if [ "$BW_STATE" = "unlocked" ] && [ -n "${BW_SESSION:-}" ]; then
    echo "Bitwarden 当前已处于解锁状态。"
  else
    BW_WAS_LOCKED=1
    ATTEMPT=1
    while [ "$ATTEMPT" -le 3 ]; do
      echo "请输入 Bitwarden 主密码（输入过程不会回显）:"
      if BW_SESSION="$("$BW_BIN" unlock --raw)"; then
        if [ -n "$BW_SESSION" ]; then
          export BW_SESSION
          break
        fi
      fi
      if [ "$ATTEMPT" -ge 3 ]; then
        echo "Bitwarden 解锁失败次数过多，已退出。" >&2
        exit 1
      fi
      echo "Bitwarden 密码有误或解锁失败，请重试 ($ATTEMPT/3)..." >&2
      ATTEMPT=$((ATTEMPT + 1))
    done
  fi

  echo "正在同步最新 Bitwarden 云端条目..."
  "$BW_BIN" sync --session "$BW_SESSION" >/dev/null
  echo
fi

# -------------------- Phase 2/4: KuroPass 账号注册或解锁 --------------------
DB_INFO="$(python3 -c 'import os, sqlite3, sys
p = sys.argv[1]
if not os.path.exists(p):
    print("0|")
    sys.exit(0)
try:
    conn = sqlite3.connect(p)
    row = conn.execute("SELECT name FROM sqlite_master WHERE type='\''table'\'' AND name='\''accounts'\''").fetchone()
    if not row:
        print("0|")
        sys.exit(0)
    ac = conn.execute("SELECT email FROM accounts LIMIT 1").fetchone()
    print(f"1|{ac[0]}" if ac else "0|")
except Exception:
    print("0|")' "$DB_PATH")"

IS_INIT="${DB_INFO%%|*}"
EXISTING_EMAIL="${DB_INFO#*|}"

if [ "$IS_INIT" = "1" ]; then
  echo "==> [2/4] 检测到本机已存在 KuroPass 账户 ($EXISTING_EMAIL)，将直接解锁并导入"
  printf "请输入 KuroPass 主密码（不会回显）: "
  read -r -s KP_PW
  echo ""
else
  PRELOGIN_CODE="000"
  if [ "$LOCAL_ONLY" -eq 0 ]; then
    PRELOGIN_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"email":sys.argv[1]}))' "$EMAIL")"
    PRELOGIN_RESP="$(curl -s -w '\nHTTP_CODE:%{http_code}' -X POST "$RELAY/_veyl/sync/prelogin" -H "Content-Type: application/json" -d "$PRELOGIN_PAYLOAD" || printf "\nHTTP_CODE:000")"
    PRELOGIN_CODE="${PRELOGIN_RESP##*HTTP_CODE:}"
  fi

  if [ "$LOCAL_ONLY" -eq 0 ] && [ "$PRELOGIN_CODE" = "200" ]; then
    echo "==> [2/4] 检测到 $EMAIL 已在云端注册，将直接登录并拉取到本地库"
    LOGIN_ATTEMPT=1
    while [ "$LOGIN_ATTEMPT" -le 3 ]; do
      printf "请输入 KuroPass 主密码（不会回显）: "
      read -r -s KP_PW
      echo ""

      set +e
      LOGIN_OUT="$(KUROPASS_MASTER_PASSWORD="$KP_PW" "$KUROPASS_BIN" --db "$DB_PATH" login --email "$EMAIL" --relay "$RELAY" 2>&1)"
      LOGIN_RC=$?
      set -e

      if [ "$LOGIN_RC" -eq 0 ]; then
        echo "$LOGIN_OUT"
        break
      fi

      echo "云端登录失败: $LOGIN_OUT" >&2
      KP_PW=""
      if [ "$LOGIN_ATTEMPT" -ge 3 ]; then
        echo "登录失败次数过多，已退出。" >&2
        exit 1
      fi
      echo "主密码有误，请重试 ($LOGIN_ATTEMPT/3)..." >&2
      LOGIN_ATTEMPT=$((LOGIN_ATTEMPT + 1))
    done
    echo
  else
    echo "==> [2/4] 创建并注册你的 KuroPass 主账号: $EMAIL"
  while true; do
    printf "请设置新的 KuroPass 主密码（建议 12 位以上字母+数字+符号，不会回显）: "
    read -r -s KP_PW
    echo ""
    if [ -z "$KP_PW" ]; then
      echo "主密码不能为空，请重新输入。" >&2
      continue
    fi
    printf "再次确认新的 KuroPass 主密码（不会回显）: "
    read -r -s KP_PW2
    echo ""
    if [ "$KP_PW" != "$KP_PW2" ]; then
      echo "两次输入的主密码不一致，请重试。" >&2
      continue
    fi
    unset KP_PW2

    PW_CHECK_OUT="$(KUROPASS_MASTER_PASSWORD="$KP_PW" "$KUROPASS_BIN" password-check --email "$EMAIL" 2>&1 || true)"
    echo "$PW_CHECK_OUT"
    if echo "$PW_CHECK_OUT" | grep -q "Master policy.*: PASS"; then
      break
    fi
    echo "主密码强度不足（需 >= 8 位且 zxcvbn 评分 >= 2），请更换更强密码。" >&2
  done

  if [ "$LOCAL_ONLY" -eq 1 ]; then
    REG_JSON="$(KUROPASS_MASTER_PASSWORD="$KP_PW" "$KUROPASS_BIN" --db "$DB_PATH" register --email "$EMAIL" --local-only --json)"
  else
    HEALTH_JSON="$(curl -sf "$RELAY/_veyl/sync/health")"
    REQ_OTP="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("1" if d.get("email_verification_required") else "0")' "$HEALTH_JSON")"

    OTP_ATTEMPT=1
    REG_JSON=""
    while true; do
      OTP_ARGS=""
      if [ "$REQ_OTP" = "1" ]; then
        if [ "$OTP_ATTEMPT" -eq 1 ]; then
          echo "正在向 $EMAIL 发送 6 位注册验证码..."
          SEND_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"email":sys.argv[1],"purpose":"register"}))' "$EMAIL")"
          SEND_RESP="$(curl -s -w '\nHTTP_CODE:%{http_code}' -X POST "$RELAY/_veyl/auth/send-code" -H "Content-Type: application/json" -d "$SEND_PAYLOAD")"
          SEND_CODE="${SEND_RESP##*HTTP_CODE:}"
          SEND_BODY="${SEND_RESP%$'\n'HTTP_CODE:*}"
          if [ "$SEND_CODE" = "200" ]; then
            echo "验证码已发送，请打开邮箱 $EMAIL 查收（10 分钟内有效，可能在垃圾邮件夹）。"
          elif [ "$SEND_CODE" = "429" ]; then
            echo "提示：验证码刚发送过（60 秒冷却中），请直接使用刚才收到的 6 位验证码。"
          else
            echo "发送验证码失败 (HTTP $SEND_CODE): $SEND_BODY" >&2
            exit 1
          fi
        fi
        printf "请输入收到的 6 位邮箱验证码: "
        read -r OTP_CODE
        OTP_CODE="$(echo "$OTP_CODE" | tr -d '[:space:]')"
      fi

      set +e
      if [ "$REQ_OTP" = "1" ]; then
        REG_JSON="$(KUROPASS_MASTER_PASSWORD="$KP_PW" "$KUROPASS_BIN" --db "$DB_PATH" register --email "$EMAIL" --relay "$RELAY" --code "$OTP_CODE" --json 2>&1)"
      else
        REG_JSON="$(KUROPASS_MASTER_PASSWORD="$KP_PW" "$KUROPASS_BIN" --db "$DB_PATH" register --email "$EMAIL" --relay "$RELAY" --json 2>&1)"
      fi
      REG_RC=$?
      set -e

      if [ "$REG_RC" -eq 0 ]; then
        break
      fi
      echo "云端注册失败: $REG_JSON" >&2
      if [ "$REQ_OTP" = "1" ] && [ "$OTP_ATTEMPT" -lt 3 ]; then
        echo "你可以重新输入正确的 6 位验证码重试 ($OTP_ATTEMPT/3)。"
        OTP_ATTEMPT=$((OTP_ATTEMPT + 1))
        continue
      fi
      exit 1
    done
  fi

  ACCT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["account_id"])' "$REG_JSON")"
  echo
  echo "==================== KuroPass 账号注册完成 ===================="
  echo "  邮箱 (Email)     : $EMAIL"
  echo "  账号 ID          : $ACCT_ID"
  if [ "$LOCAL_ONLY" -eq 0 ]; then
    echo "  云端中继         : $RELAY"
  fi
  echo "  提示：已启用仅主密码零知识登录，可直接使用邮箱与主密码在 Mac / iPhone / Android 登录。"
  echo "==============================================================="
  echo
fi
fi

# -------------------- Phase 3/4: Bitwarden 导入 --------------------
if [ -n "$EXPORT_FILE" ]; then
  echo "==> [3/4] 正在从 $EXPORT_FILE 加密导入条目到 KuroPass"
  if [ -n "$EXPORT_PASSWORD" ]; then
    KUROPASS_MASTER_PASSWORD="$KP_PW" \
      "$KUROPASS_BIN" --db "$DB_PATH" import-bitwarden --export-password "$EXPORT_PASSWORD" "$EXPORT_FILE"
  else
    KUROPASS_MASTER_PASSWORD="$KP_PW" \
      "$KUROPASS_BIN" --db "$DB_PATH" import-bitwarden "$EXPORT_FILE"
  fi
  unset EXPORT_PASSWORD
  EXPORT_PASSWORD=""
  echo
else
  echo "==> [3/4] 导出 Bitwarden 加密条目前往受保护临时目录并导入 KuroPass"
  TMP_DIR="$(mktemp -d -t kuropass-bw.XXXXXX)"
  chmod 700 "$TMP_DIR"
  EXPORT_JSON="$TMP_DIR/bitwarden-export.json"

  "$BW_BIN" export --format json --output "$EXPORT_JSON" --session "$BW_SESSION" >/dev/null
  chmod 600 "$EXPORT_JSON"
  "$BW_BIN" lock >/dev/null 2>&1 || true

  KUROPASS_MASTER_PASSWORD="$KP_PW" \
    "$KUROPASS_BIN" --db "$DB_PATH" import-bitwarden "$EXPORT_JSON"

  rm -rf "$TMP_DIR"
  TMP_DIR=""
  echo "临时明文导出文件已立即彻底清除。"
  echo
fi

# -------------------- Phase 4/4: 云端零知识同步与审计校验 --------------------
if [ "$LOCAL_ONLY" -eq 0 ]; then
  echo "==> [4/4] 正在端到端加密同步全部条目到 $RELAY 并发布分享公钥..."
  KUROPASS_MASTER_PASSWORD="$KP_PW" \
    "$KUROPASS_BIN" --db "$DB_PATH" sync --relay "$RELAY"
else
  echo "==> [4/4] 本地审计链校验..."
fi

"$KUROPASS_BIN" --db "$DB_PATH" audit-verify
echo

if [ -n "$EXPORT_FILE" ] && [ -f "$EXPORT_FILE" ]; then
  printf "导入并云端同步已完成！是否立即删除明文 Bitwarden 导出文件 (%s)？[y/N]: " "$EXPORT_FILE"
  read -r DEL_ANS
  if [ "$DEL_ANS" = "y" ] || [ "$DEL_ANS" = "Y" ]; then
    rm -f "$EXPORT_FILE"
    echo "已安全删除明文导出文件: $EXPORT_FILE"
  else
    echo "已保留原文件，请确认无误后手动删除: $EXPORT_FILE"
  fi
  echo
fi

echo "全部完成！现在打开 /Applications/KuroPass.app 并使用主密码解锁（可在设置中开启 Touch ID / Face ID）。"
