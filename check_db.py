import asyncio
import asyncpg
import ssl
import os
from dotenv import load_dotenv

# Загружаем конфиг
load_dotenv(".env")
CONFIG_ENV_PATH = os.getenv("CONFIG_ENV_PATH", "")
if CONFIG_ENV_PATH and os.path.isfile(CONFIG_ENV_PATH):
    load_dotenv(CONFIG_ENV_PATH)

async def main():
    print("🔌 Подключение к БД...")
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    
    conn = await asyncpg.connect(
        host=os.getenv("EXT_PG_HOST"),
        port=int(os.getenv("EXT_PG_PORT", "5432")),
        database=os.getenv("EXT_PG_DB"),
        user=os.getenv("EXT_PG_USER"),
        password=os.getenv("EXT_PG_PASSWORD"),
        ssl=ssl_ctx
    )
    print("✅ Подключено!\n")
    
    # Проверяем последние 10 записей
    rows = await conn.fetch("""
        SELECT server_id, ip::text, jail, ban_count, last_seen, updated_at
        FROM fail2ban_bans
        ORDER BY last_seen DESC
        LIMIT 10
    """)
    
    if not rows:
        print("⚠️  В базе нет записей")
    else:
        print(f"📊 Последние {len(rows)} записей в fail2ban_bans:\n")
        print(f"{'Сервер':<20} | {'IP':<18} | {'Jail':<10} | {'Банов':<6} | {'Последний бан':<20}")
        print("-" * 80)
        for row in rows:
            print(f"{row['server_id']:<20} | {row['ip']:<18} | {row['jail']:<10} | {row['ban_count']:<6} | {row['last_seen'].strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Проверяем конкретно IP 1.2.3.4
    print("\n" + "=" * 80)
    print("🔍 Проверяем IP 1.2.3.4:\n")
    row = await conn.fetchrow("""
        SELECT server_id, ip::text, jail, ban_count, first_seen, last_seen
        FROM fail2ban_bans
        WHERE ip = '1.2.3.4'::inet
    """)
    
    if row:
        print(f"✅ IP 1.2.3.4 найден в базе!")
        print(f"   Сервер: {row['server_id']}")
        print(f"   Jail: {row['jail']}")
        print(f"   Количество банов: {row['ban_count']}")
        print(f"   Первый бан: {row['first_seen']}")
        print(f"   Последний бан: {row['last_seen']}")
    else:
        print("❌ IP 1.2.3.4 НЕ найден в базе")
    
    await conn.close()

if __name__ == "__main__":
    asyncio.run(main())
