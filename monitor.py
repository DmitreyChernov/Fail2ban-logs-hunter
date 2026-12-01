import asyncio
import asyncpg
import asyncpg.exceptions
import ssl
import re
import os
import json
import ipaddress
import logging
from datetime import datetime

import aiohttp
from dotenv import load_dotenv

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

load_dotenv("/app/.env")
CONFIG_ENV_PATH = os.getenv("CONFIG_ENV_PATH", "")
SERVER_ID = os.getenv("SERVER_ID", "unknown-server")
LOG_PATH = os.getenv("LOG_PATH", "/var/log/fail2ban.log")

if not CONFIG_ENV_PATH or not os.path.isfile(CONFIG_ENV_PATH):
    logger.error(f"Файл конфигурации не найден: {CONFIG_ENV_PATH}")
    exit(1)

logger.info(f"Загружаем реальный .env из: {CONFIG_ENV_PATH}")
load_dotenv(CONFIG_ENV_PATH)

EXT_PG_HOST = os.getenv("EXT_PG_HOST")
EXT_PG_PORT = int(os.getenv("EXT_PG_PORT", "5432"))
EXT_PG_DB = os.getenv("EXT_PG_DB")
EXT_PG_USER = os.getenv("EXT_PG_USER")
EXT_PG_PASSWORD = os.getenv("EXT_PG_PASSWORD")

GEOIP_URL = os.getenv("GEOIP_URL_TEMPLATE", "https://ipwho.is/{ip}")
GEOIP_TIMEOUT = int(os.getenv("GEOIP_TIMEOUT", "8"))
GEOIP_PAUSE = float(os.getenv("GEOIP_PAUSE", "1.2"))

BAN_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+\s+fail2ban\.actions\s*\[\d+\]:\s+NOTICE\s+\[([^\]]+)\]\s+Ban\s+([0-9a-fA-F\.:]+)"
)

db_pool = None
_geo_lock = asyncio.Lock()


async def init_db_pool():
    global db_pool
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    logger.info("Подключение к пулу БД...")
    db_pool = await asyncpg.create_pool(
        host=EXT_PG_HOST, port=EXT_PG_PORT, database=EXT_PG_DB,
        user=EXT_PG_USER, password=EXT_PG_PASSWORD,
        ssl=ssl_ctx,
        min_size=1, max_size=3,
        timeout=30.0
    )
    logger.info("Пул БД успешно создан")

    await db_pool.execute(
        "ALTER TABLE fail2ban_bans ADD COLUMN IF NOT EXISTS geoip JSONB"
    )
    logger.info("Колонка geoip проверена/создана")


async def _cached_geoip(ip):
    row = await db_pool.fetchrow(
        "SELECT geoip FROM fail2ban_bans WHERE ip = $1::inet AND geoip IS NOT NULL LIMIT 1",
        ip
    )
    return row["geoip"] if row and row["geoip"] else None


async def get_geoip(ip):
    """JSON по IP: сначала готовый из БД (любой сервер), иначе ipwhois. Строка или None."""
    try:
        cached = await _cached_geoip(ip)
        if cached:
            return cached
    except Exception as e:
        logger.warning(f"Чтение кэша geoip для {ip}: {e}")

    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return json.dumps({"success": False, "message": "private range"})
    except ValueError:
        return None

    async with _geo_lock:
        # пока ждали очередь, другой таск мог уже сохранить этот IP
        try:
            cached = await _cached_geoip(ip)
            if cached:
                return cached
        except Exception:
            pass

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    GEOIP_URL.format(ip=ip),
                    timeout=aiohttp.ClientTimeout(total=GEOIP_TIMEOUT)
                ) as resp:
                    if resp.status != 200:
                        logger.warning(f"GeoIP HTTP {resp.status} для {ip}")
                        return None
                    data = await resp.json(content_type=None)
            await asyncio.sleep(GEOIP_PAUSE)
            return json.dumps(data, ensure_ascii=False)
        except Exception as e:
            logger.warning(f"GeoIP запрос не удался для {ip}: {type(e).__name__}: {e}")
            return None


async def write_ban(ban_time_str, jail, ip):
    if not db_pool:
        logger.error("Пул БД не инициализирован!")
        return

    try:
        ban_dt = datetime.strptime(ban_time_str, "%Y-%m-%d %H:%M:%S")
        geo_raw = await get_geoip(ip)

        await db_pool.execute("""
            INSERT INTO fail2ban_bans (server_id, ip, jail, first_seen, last_seen, ban_count, geoip)
            VALUES ($1, $2::inet, $3, $4, $4, 1, $5::jsonb)
            ON CONFLICT (server_id, ip, jail) DO UPDATE SET
                last_seen = EXCLUDED.last_seen,
                ban_count = fail2ban_bans.ban_count + 1,
                geoip = COALESCE(fail2ban_bans.geoip, EXCLUDED.geoip),
                updated_at = NOW()
        """, SERVER_ID, ip, jail, ban_dt, geo_raw)

        country = None
        if geo_raw:
            try:
                country = json.loads(geo_raw).get("country")
            except Exception:
                pass

        logger.info(f"✅ Бан записан/обновлен: IP={ip}, Jail={jail}, Страна={country or '—'}")

    except asyncpg.exceptions.UniqueViolationError:
        logger.error("❌ Ошибка UNIQUE CONSTRAINT. Проверьте наличие индекса на (server_id, ip, jail)!")
    except Exception as e:
        logger.error(f"❌ Ошибка записи бана IP={ip}, Jail={jail}. Детали: {e}")


async def tail_log():
    logger.info(f"🚀 Запуск мониторинга лога: {LOG_PATH}")
    logger.info(f"🖥️ Сервер ID: {SERVER_ID}")

    while True:
        try:
            process = await asyncio.create_subprocess_exec(
                "tail", "-F", LOG_PATH,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            logger.info("Процесс tail запущен")

            try:
                while True:
                    line = await process.stdout.readline()
                    if not line:
                        logger.warning("tail процесс завершился или потерял связь с файлом. Перезапуск...")
                        break

                    line_str = line.decode("utf-8", errors="ignore").strip()
                    match = BAN_REGEX.search(line_str)

                    if match:
                        ban_time = match.group(1)
                        jail = match.group(2)
                        ip = match.group(3)

                        asyncio.create_task(write_ban(ban_time, jail, ip))

            finally:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    process.kill()

        except Exception as e:
            logger.error(f"💥 Критическая ошибка в цикле мониторинга: {e}")
            logger.info("Перезапуск через 5 секунд...")
            await asyncio.sleep(5)


if __name__ == "__main__":
    try:
        loop = asyncio.get_event_loop()
        loop.run_until_complete(init_db_pool())
        loop.run_until_complete(tail_log())
    except KeyboardInterrupt:
        logger.info("🛑 Получен сигнал остановки. Завершение работы...")
        if db_pool:
            loop.run_until_complete(db_pool.close())
