name: vless-scan

on:
  schedule:
    - cron: "0 */6 * * *"  # كل 6 ساعات بالضبط
  workflow_dispatch:

permissions:
  contents: write

concurrency:
  group: vless-scan
  cancel-in-progress: false

env:
  PYTHONUNBUFFERED: "1"
  MIN_SPEED_MBPS: "1.5"
  # ⏱️ اكتشاف المصادر: 5.5 ساعة (أقل من 6) لضمان التشغيل في كل جولة
  # حتى لو تأخر GitHub Actions بـ 5-15 دقيقة
  SOURCES_DISCOVERY_INTERVAL_HOURS: "5.5"
  SOURCES_MAX_ACTIVE: "60"
  SOURCES_DEAD_REVIVE_DAYS: "14"
  SOURCES_DEAD_FAIL_STREAK: "5"
  WALL_BUDGET: "720"

jobs:
  scan:
    runs-on: ubuntu-22.04
    timeout-minutes: 60

    steps:
      # ═══════════ 1. جلب الكود ═══════════
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 1

      # ═══════════ 2. إعداد بايثون ═══════════
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: pip

      - name: Install Python dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -q aiohttp aiohttp-socks

      # ═══════════ 3. تحميل Xray (ديناميكي + بدائل) ═══════════
      - name: Download Xray (dynamic + fallback)
        shell: bash
        run: |
          set -euo pipefail
          WORKDIR="${{ github.workspace }}"
          mkdir -p /tmp/xray_dl
          cd /tmp/xray_dl

          API="https://api.github.com/repos/XTLS/Xray-core/releases/latest"
          TAG=$(curl -fsSL "$API" | grep -m1 '"tag_name"' | cut -d '"' -f4 || true)
          if [ -z "${TAG:-}" ]; then
            TAG="v26.11.9"
            echo "⚠️ API failed, using fallback tag: $TAG"
          fi
          echo "✅ Xray tag: $TAG"

          ASSET="Xray-linux-64.zip"
          URLS=(
            "https://github.com/XTLS/Xray-core/releases/download/${TAG}/${ASSET}"
            "https://ghproxy.net/https://github.com/XTLS/Xray-core/releases/download/${TAG}/${ASSET}"
            "https://gh-proxy.com/https://github.com/XTLS/Xray-core/releases/download/${TAG}/${ASSET}"
            "https://ghfast.top/https://github.com/XTLS/Xray-core/releases/download/${TAG}/${ASSET}"
            "https://github.com/XTLS/Xray-core/releases/latest/download/${ASSET}"
          )

          OK=0
          for u in "${URLS[@]}"; do
            echo "🔽 Try: $u"
            if curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 180 -o "$ASSET" "$u"; then
              OK=1
              echo "✅ Downloaded from: $u"
              break
            fi
          done

          if [ "$OK" -ne 1 ]; then
            echo "❌ All Xray download URLs failed"
            exit 1
          fi

          ls -lh "$ASSET"
          unzip -o -q "$ASSET" -d xray_tmp

          xray_bin=$(find xray_tmp -type f -name "xray" | head -n 1)
          if [ -z "$xray_bin" ]; then
            echo "❌ xray binary not found in zip"
            find xray_tmp -maxdepth 2 -type f
            exit 1
          fi

          echo "🔍 Found xray at: $xray_bin"
          install -m 755 "$xray_bin" "$WORKDIR/xray"
          install -m 755 "$xray_bin" /usr/local/bin/xray || true

          find xray_tmp -type f -name "*.dat" -exec cp -f {} "$WORKDIR/" \; || true
          rm -rf xray_tmp "$ASSET"
          cd "$WORKDIR"

          echo "=== Verify Xray ==="
          ls -la "$WORKDIR/xray"
          "$WORKDIR/xray" version | head -n 2

      # ═══════════ 4. تشغيل WARP عبر WireGuard (Zero Trust) ═══════════
      - name: Setup WireGuard WARP (Zero Trust)
        shell: bash
        env:
          WG_PRIVATE_KEY: ${{ secrets.WG_PRIVATE_KEY }}
          WG_ADDRESS: ${{ secrets.WG_ADDRESS }}
          WG_PUBLIC_KEY: ${{ secrets.WG_PUBLIC_KEY }}
          WG_ENDPOINT: ${{ secrets.WG_ENDPOINT }}
        run: |
          set -euo pipefail

          if [ -z "${WG_PRIVATE_KEY:-}" ] || [ -z "${WG_PUBLIC_KEY:-}" ] || [ -z "${WG_ENDPOINT:-}" ]; then
            echo "⚠️ مفاتيح WARP غير مضافة في Secrets — سيتم تشغيل الماسح بدون WARP."
            exit 0
          fi

          echo "🔧 Installing wireguard-tools..."
          sudo apt-get update -qq
          sudo apt-get install -y -qq wireguard-tools iproute2 resolvconf

          echo "📝 Writing /etc/wireguard/wg0.conf..."
          sudo mkdir -p /etc/wireguard
          sudo tee /etc/wireguard/wg0.conf > /dev/null <<EOF
          [Interface]
          PrivateKey = ${WG_PRIVATE_KEY}
          Address = ${WG_ADDRESS}
          DNS = 1.1.1.1
          MTU = 1280

          [Peer]
          PublicKey = ${WG_PUBLIC_KEY}
          AllowedIPs = 0.0.0.0/0, ::/0
          Endpoint = ${WG_ENDPOINT}
          PersistentKeepalive = 25
          EOF
          sudo chmod 600 /etc/wireguard/wg0.conf

          echo "🚀 Bringing up wg0..."
          if ! sudo wg-quick up wg0; then
            echo "❌ wg-quick up failed — printing recent journal:"
            sudo journalctl --no-pager -n 30 || true
            exit 0
          fi
          sleep 3

          echo "=== wg show ==="
          sudo wg show

          echo "=== WARP verify ==="
          curl -s --max-time 10 https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(warp|ip|colo)=" || echo "(trace failed)"

          echo "=== Direct IP ==="
          curl -s --max-time 10 https://api.ipify.org || true
          echo ""

      # ═══════════ 5. تشغيل الماسح (مع الاكتشاف كل 6 ساعات) ═══════════
      - name: Run Scanner (v4.4 + auto-discovery)
        env:
          BOT_TOKEN: ${{ secrets.BOT_TOKEN }}
          ADMIN_ID: ${{ secrets.ADMIN_ID }}
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          echo "🚀 Starting scanner (discovery interval: 5.5h, workflow: 6h)"
          python scanner.py

      # ═══════════ 6. إغلاق WARP ═══════════
      - name: Teardown WARP
        if: always()
        shell: bash
        run: |
          if sudo wg show wg0 &> /dev/null; then
            echo "🔻 Bringing down wg0..."
            sudo wg-quick down wg0 || true
          fi

      # ═══════════ 7. حفظ الحالة والاشتراكات ═══════════
      - name: Commit state + outputs
        if: always()
        shell: bash
        env:
          PUSH_TOKEN: ${{ secrets.GH_PUSH_TOKEN || secrets.GITHUB_TOKEN }}
        run: |
          set -euo pipefail
          git config user.name "scanner-bot"
          git config user.email "bot@users.noreply.github.com"

          # إزالة الملفات الثنائية قبل الـ commit
          rm -f xray geoip.dat geosite.dat 2>/dev/null || true

          # إضافة الملفات المهمة
          for f in front_domains.json cf_pool.json stats.json sources_discovered.json; do
            [ -f "$f" ] && git add "$f" || true
          done
          for d in sub out cache; do
            [ -d "$d" ] && git add "$d/" || true
          done

          if git diff --cached --quiet; then
            echo "ℹ️ No changes to commit"
            exit 0
          fi

          git commit -m "scan: $(date -u +%FT%TZ) [skip ci]"

          git remote set-url origin "https://x-access-token:${PUSH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
          git push origin HEAD:main || git push --force-with-lease origin HEAD:main
