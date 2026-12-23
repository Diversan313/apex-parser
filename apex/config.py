"""Константы, пути, regex, кэши, SSL, флаги вывода."""
import os
import re
import ssl
import threading
import ipaddress

# Пути и файлы
WHITE_IP_FILE = os.path.join("arch", "lists", "white_ip.txt")
WHITE_IP_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/refs/heads/main/cidrwhitelist.txt"  # пусто = локал white_ip.txt
MMDB_PATH = os.path.join("arch", "data", "GeoLite2-Country.mmdb")
MMDB_URL = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb"
SNI_WHITELIST_PATH = os.path.join("arch", "lists", "whitelist.txt")
SNI_WHITELIST_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt"

# Hysteria2 (ядро для теста только hy2)
HYSTERIA2_CORE = True
HY2_CORE_FILE = os.path.join("bin", "hysteria2.exe" if os.name == "nt" else "hysteria2")
HY2_CORE_URL_WINDOWS = "https://github.com/apernet/hysteria/releases/latest/download/hysteria-windows-amd64.exe"
HY2_CORE_URL_LINUX = "https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64"

# Ядро Xray
AUTO_DOWNLOAD_XRAY = True           # качать ядро Xray, если его нет в корне (win/linux)
XRAY_CORE_URL_WINDOWS = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip"
XRAY_CORE_URL_LINUX = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"

# Chunker (apex/chunker.py)
XRAY_CHUNKER_ENABLED = True         # False = процесс Xray на каждый конфиг
XRAY_CHUNKER_SIZE = 0               # 0 = авто (по CPU/RAM); или фиксированный чанк 8-64
XRAY_CHUNKER_MAX_WORKERS = 8        # потоков тестирования портов внутри чанка
XRAY_CHUNKER_START_TIMEOUT = 3.0    # сек, ожидание старта чанка (много инбаундов - дольше одиночного)

# Зеркало GitVerse (деплой из workflow; токен — в секретах GITVERSE_TOKEN)
GITVERSE_ENABLED = True             # False = GitVerse пропускается
GITVERSE_REPO = "https://gitverse.ru/bikinitw22/apelsintel.git"

# Checkbones (apex/checkbones)
CHECKBONES_ENABLED = True           # False = CI пропускает самопроверку
CHECKBONES_QUICK = True             # True = быстрый режим (без серверных заглушек); False = полный

# Sources
SECURE_SOURCES_GITHUB = True        # скрыть сурса в приватном репо
SPLIT_SOURCES = True                # True = sources_wl/bl, False = один sources.txt
ENABLE_TG_SOURCES = True            # parser_tg.py и sources_tg.txt (нужны TG_API_ID / HASH / SESSION)
DECRYPT_HAPP = True                 # расшифровывать happ://crypt* ссылки в источниках
SOURCES_DIR = os.path.join("apex", "sources")  # локальные сурса при SECURE=False

# Параллелизм
MAX_WORKERS = 15                    # потоки RD теста Xray
TCP_PREFILTER_WORKERS = 250         # потоков TCP-префильтра в чанкере
SOURCE_FETCH_WORKERS = 100          # потоков скачивания источников (I/O-bound, можно много)

# Скачивание источников
SOURCE_FETCH_TIMEOUT = 5            # сек, таймаут одной сокетной операции (connect/recv)
SOURCE_FETCH_RETRIES = 1            # повторов транзиентных ошибок на источник
SOURCE_FETCH_DEADLINE = 30          # сек, стенка на один источник (все попытки, redirect, Kameleon, happ)
FETCH_HEARTBEAT_SEC = 300           # сек между строками прогресса фазы скачивания
SOURCE_MAX_BYTES = 4 * 1024 * 1024  # потолок тела одной подписки
DNS_RESOLVE_TIMEOUT = 5             # сек, потолок одного getaddrinfo
DNS_BULK_WORKERS = 250              # потоков параллельного DNS-прогрева кэша
DNS_BULK_DEADLINE = 600             # сек, жёсткий потолок стадии DNS-прогрева

# Prox
PROX_ENABLED = 1                    # 1 = geo-block источники и happ-декрипт идут через сторонние сервисы
PROX_SERVICES = "kfwl, linllc"      # прокси-сервисы через запятую, по порядку
PROX_CONCURRENCY = 8                # параллельных запросов через сервисы
PROX_TIMEOUT = 15                   # сек, потолок одного запроса

# Лимиты уникальности
MAX_CONFIGS_PER_IP_WL = 5           # макс. конфигов на один IP в WL
MAX_CONFIGS_PER_IP_BL = 1           # макс. конфигов на один IP в BL
MAX_CONFIGS_PER_SUBNET_BL = 5       # макс. конфигов на /24 в BL
MAX_CONFIGS_PER_EXIT_IP_BL = 3      # макс. конфигов на один ВЫХОДНОЙ IP в BL (CF-подсети — исключение)
MAX_CONFIGS_PER_EXIT_SUBNET_BL = 10 # макс. конфигов на /24 ВЫХОДНОЙ подсети в BL (CF-подсети — исключение)
EXOTIC_MAX_NODES = 5                # страна «экзотическая», если в ней нод <= N

# WL / SNI
RU_SNI_RATIO = 0.0                  # доля прочих .ru/.su SNI → WL (0.0–1.0)

# Белые источники входа (поверх white_ip.txt)
WL_ONLY_WHITE_IP = 1                # 1 = в WL только конфиги с белым входом; по словам/SNI — BL
TWL_WHITE_ENABLED = 1               # 1 = второй источник белых IP: измеренный список пропускаемых через БС адресов
TWL_WHITE_URL = "https://raw.githubusercontent.com/openlibrecommunity/twl/main/code/subnet/out/subnets.c.json"
TWL_WHITE_FILE = os.path.join("arch", "lists", "twl_white.json")
ASN_WHITE_ENABLED = 1               # 1 = владелец сети белый, если в twl есть >=K его CIDR
ASN_WHITE_MIN_SUBNETS = 3           # K: сколько CIDR владельца должно быть в twl
MMDB_ASN_PATH = os.path.join("arch", "data", "GeoLite2-ASN.mmdb")
MMDB_ASN_URL = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb"

# BL
BL_RU_TO_WL = True                  # живые BL с RU-выходом перекидывать в WL
BL_MINORITY_RATIO = 0.10            # доля старых протоколов (vmess/trojan/ss) в BL

# Xray / сетевые тесты
WL_MIN_SUCCESS_COUNT = 1            # успешных тестов для WL
BL_MIN_SUCCESS_COUNT = 2            # успешных тестов для BL
XRAY_START_TIMEOUT = 1.2            # сек, старт xray
XRAY_TEST_TIMEOUT = 6.0             # сек, проверка через xray
TCP_CHECK_TIMEOUT = 1.7             # сек, TCP pre-check
SOCKET_DEFAULT_TIMEOUT = 7          # сек, глобальный потолок DNS и всех неявных сокетов

# Kameleon
KAMELEON_ENABLED = True             # использовать Kameleon
KAMELEON_PARALLEL = True            # True = все варианты одновременно (быстрее); False = по очереди
KAMELEON_MAX_WORKERS = 4            # потоков одновременных попыток (при KAMELEON_PARALLEL=True)
KAMELEON_APPS = "happ, incy"        # клиенты через запятую (пусто = весь набор)
KAMELEON_OSES = "android, ios"      # ОС через запятую (пусто = весь набор)

# Фильтры
REMOVE_CF_WARP = True               # отсекать Cloudflare / WARP
REMOVE_CF_EXIT = False              # отсекать конфиги с ВЫХОДОМ через WARP/Cloudflare (по exit IP)
REMOVE_PRIVATE_INVALID = True       # отсекать private / invalid / loopback
REMOVE_UNSAFE = True                # отсекать небезопасные: allowInsecure=1, plaintext без TLS
HEAL_CONFIG = True                  # вычищать рекламный мусор из параметров ссылок
KEEP_PREV_ALIVES = True             # подмешивать прошлые alive в кандидаты

# Вывод файлов
SORT_BY_PING = False                # сортировать конфиги по пингу (ниже — выше)
WRITE_LATEST_JSON = True            # stats/latest.json
WRITE_SOURCES_REPORT = 1            # stats/sources_report*.txt за прогон
WRITE_BASE64 = True                 # alive_*.txt (base64)
WRITE_PLAIN = True                  # alive_plain_*.txt
WRITE_YAML = True                   # alive_*.yaml (Clash)
WRITE_FULL = True                   # писать full-списки (иначе только WL/BL)
WRITE_OTHER_AI = True               # отдельный список под AI subs/other/AI/
WRITE_OTHER_CF = True               # конфиги с выходом через WARP/Cloudflare в subs/other/CF/
WRITE_OTHER_TORRENT = True          # отдельный список под торрент subs/other/torrent/
WRITE_OTHER_PROTOCOLS = True        # разбивка по протоколам в subs/other/protocols/
WRITE_OTHER_EXOTIC = True           # редкие страны (мало нод) в subs/other/exotic/
WRITE_OTHER_COUNTRIES = True        # списки по странам в subs/other/countries/
WRITE_OTHER_CONTINENTS = True       # списки по континентам subs/other/continents/
DELETE_MISSING_COUNTRIES = True     # удалять старые country-папки

# Заголовки подписок
SUBSCRIPTION_HEADERS = True         # писать заголовки в base64/plain подписки
SUBSCRIPTION_TITLE = "Apex"         # имя подписки в клиенте
SUBSCRIPTION_UPDATE_INTERVAL = 1    # часы между автообновлениями (0 = строка не пишется)
SUBSCRIPTION_ANNOUNCE = ""          # описание подписки (пусто = строка не пишется)
SUBSCRIPTION_SUPPORT_URL = ""       # ссылка поддержки (пусто = строка не пишется)
SUBSCRIPTION_WEB_PAGE_URL = ""      # ссылка на страницу проекта (пусто = не пишется)

# Rename (имя в клиенте)
UTF8_CONFIG_NAMES = True            # False = обычная кодировка (совместимость), True = raw UTF-8 (оптимизация и читабельность)
RENAME_PREFIX_WL = "[WL]"           # тег конфигов белого списка
RENAME_PREFIX_BL = "[BL]"           # тег конфигов чёрного списка
RENAME_PREFIX_AI = "[AI]"           # тег всех конфигов в subs/other/AI/
RENAME_PREFIX_CF = "[CF]"           # тег всех конфигов в subs/other/CF/
RENAME_PREFIX_TORRENT = "[TR]"      # тег всех конфигов в subs/other/torrent/
RENAME_CF_SUFFIX = "CF"             # лейбл CF-статуса в теге: [WL/CF]; пусто = CF-статус не пишется
RENAME_EXTRA_TAGS = True            # дописывать статусы AI/TR в теги всех списков: [WL/AI/TR]; CF-выход статус AI/TR не даёт
# Плейсхолдеры: {flag} {tag} {index}
# Пример: 🇳🇱 [WL] Сервер 12
RENAME_TEMPLATE = "{flag} {tag} Сервер {index}"

# SSL / HTTP
SSL_VERIFY_SOURCES = True           # проверять сертификаты источников; при битом серте — fallback без проверки
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "*/*",
}

# Cache
DNS_CACHE = {}
DNS_LOCK = threading.Lock()
GEO_ONLINE_CACHE = {}
GEO_LOCK = threading.Lock()

# Regex
WL_KEYWORDS_REGEX = re.compile(
    r"(?i)(?:^|[^a-zA-Zа-яА-Я0-9])"
    r"(?:wl|бс|обход|глусилк(?:а|и|ок|ам|ах)?|"
    r"глушилк(?:а|и|ок|ам|ах)?|whitelist|lte|"
    r"бел(?:ый|ая|ое|ые|ых|ому|ым|ыми)?(?:\s*списк(?:и|а|ов|ам|ах)?)?)"
    r"(?:$|[^a-zA-Zа-яА-Я0-9])"
)
BL_KEYWORDS_REGEX = re.compile(
    r"(?i)(?:^|[^a-zA-Zа-яА-Я0-9])"
    r"(?:bl|blacklist|black[\s_-]?list|"
    r"блеклист|блаклист|блэклист|"
    r"wifi|wi[\s_-]?fi|вай[\s_-]?фай|"
    r"чс|чёрн(?:ый|ая|ое|ые|ых|ому)?|черн(?:ый|ая|ое|ые|ых|ому)?)"
    r"(?:\s*списк(?:и|а|ов|ам|ах)?)?"
    r"(?:$|[^a-zA-Zа-яА-Я0-9])"
)
AI_KEYWORDS_REGEX = re.compile(
    r"(?i)(?:^|[^a-zA-Zа-яА-Я0-9])"
    r"(?:"
    r"ии|нейро|нейро(?:сеть|нка|нки|сети)?|нейросет(?:ь|и|ей|ям|ями|ях)?|"
    r"искусственн(?:ый|ая|ое|ые)\s*интеллект(?:а|у|ом|е)?|"
    r"ai|a\.i\.|llm|llms|gpt|chatgpt|chat[\s_-]?gpt|"
    r"openai|open[\s_-]?ai|"
    r"gemini|bard|claude|anthropic|grok|xai|x\.ai|"
    r"perplexity|copilot|bing[\s_-]?chat|"
    r"deepseek|qwen|llama|mistral|mixtral|phi[\s_-]?3?|"
    r"yi[\s_-]?large|yi[\s_-]?34b|command[\s_-]?r|"
    r"midjourney|stable[\s_-]?diffusion|sdxl|flux|"
    r"dall[\s_-]?e|dalle|sora|runway|"
    r"джбт|джпт|джипити|джи[\s_-]?пити"
    r")"
    r"(?:$|[^a-zA-Zа-яА-Я0-9])"
)
TORRENT_KEYWORDS_REGEX = re.compile(
    r"(?i)(?:^|[^a-zA-Zа-яА-Я0-9])"
    r"(?:torrent|p2p|bittorrent|"
    r"торрент|торент|п2п|пи2пи|питупи)"
    r"(?:$|[^a-zA-Zа-яА-Я0-9])"
)
TORRENT_NEGATIVE_REGEX = re.compile(
    r"(?i)(?:^|[^a-zA-Zа-яА-Я0-9])"
    r"(?:not|no|dont\s*use|don't\s*use|"
    r"не|не\s*для|нельзя|запрещено)"
    r"(?:$|[^a-zA-Zа-яА-Я0-9])"
)
EXPIRED_MARKERS_REGEX = re.compile(
    r"(?i)(?:expired|истек\w*|переехал\w*|"
    r"возьмите\s*новую|подписка\s*истекла|"
    r"недействительн\w*|не\s*действует|невалидн\w*|"
    r"invalid(?:ated)?|disabled|заблокир\w*|blocked|deactivated|"
    r"renew\s*sub|subscription\s*(?:expired|ended)|"
    r"outdated|out\s*of\s*date)"
)
DOMAIN_REGEX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9-]{2,63}$",
    re.IGNORECASE,
)
FLAG_REGEX = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
SUPPORTED_PROTOCOLS = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "hysteria2://",
    "hy2://",
)

# Cloudflare
CF_CIDRS = [
    "103.4.160.0/22",
    "103.5.72.0/22",
    "103.7.4.0/22",
    "103.8.4.0/22",
    "103.8.84.0/22",
    "103.16.0.0/12",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.24.124.0/22",
    "103.27.248.0/22",
    "103.31.4.0/22",
    "103.44.96.0/22",
    "103.252.104.0/22",
    "104.16.0.0/12",
    "108.162.192.0/18",
    "131.0.72.0/22",
    "141.101.64.0/18",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "173.245.48.0/20",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "8.6.112.0/22",
    "8.34.68.0/22",
    "8.34.146.0/24",
    "8.35.211.0/24",
    "8.39.124.0/22",
    "8.39.204.0/22",
    "8.39.214.0/24",
    "8.41.8.0/22",
    "8.47.69.0/24",
    "8.42.120.0/22",
    "8.44.0.0/22",
    "8.46.0.0/22",
    "8.48.0.0/22",
    "8.50.0.0/22",
    "8.52.0.0/22",
]
CF_NETWORKS = [ipaddress.ip_network(cidr) for cidr in CF_CIDRS]

# Cloudflare IPv6
CF_IPV6_CIDRS = [
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
]
CF_IPV6_NETWORKS = [
    ipaddress.ip_network(cidr) for cidr in CF_IPV6_CIDRS
]

# MaxMind (инициализируется в geoip.init_geoip)
try:
    import maxminddb
except ImportError:
    maxminddb = None
GEO_READER = None
