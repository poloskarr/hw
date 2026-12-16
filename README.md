# Домашнее задание № 10. TLS и авторизация

Учебный HTTP-сервер и клиент на C++17 с OpenSSL. Одна программа сервера и одна программа клиента поддерживают два режима: обычный TCP и TLS. JWT-авторизация доступна только в режиме TLS.

## Сборка

Linux или WSL (Ubuntu/Debian):

```bash
sudo apt install build-essential cmake pkg-config libssl-dev libjson-c-dev openssl python3
cmake -S . -B build
cmake --build build
bash generate_certs.sh
```

Скрипт создаёт локальный удостоверяющий центр и сертификат сервера для `localhost`. Ключи и сертификаты создаются локально и не добавляются в Git.

## Автоматическая проверка

```bash
python3 test.py
```

Тест сам запускает оба сервера на свободных локальных портах, создаёт случайные учебные пароли и секрет JWT, проверяет соединения и останавливает серверы.

## Ручной запуск

В первом терминале:

```bash
export JWT_SECRET=$(openssl rand -hex 32)
export ADMIN_PASSWORD=$(openssl rand -hex 16)
export USER_PASSWORD=$(openssl rand -hex 16)
printf 'Admin password: %s\nUser password: %s\n' "$ADMIN_PASSWORD" "$USER_PASSWORD"
./build/server tls 8443
```

Во втором терминале:

```bash
./build/server plain 8080
```

В третьем терминале:

```bash
./build/client plain 8080 /
./build/client tls 8443 /
openssl s_client -connect localhost:8443 -servername localhost -CAfile certs/ca.crt -verify_hostname localhost -verify_return_error -brief </dev/null
./build/client tls 8443 / wrong.local
./build/client tls 8443 /admin
```

Оба режима возвращают `Hello from server`. TLS-клиент дополнительно выводит результат проверки сертификата, версию протокола и набор шифров. При неправильном имени хоста подключение завершается ошибкой. Запрос `/admin` без токена возвращает 401.

## JWT-авторизация

У сервера есть две роли: `user` и `admin`. Для получения токена в третьем терминале введите пароль пользователя из первого терминала:

```bash
export LOGIN_USER=user
read -rs -p 'User password: ' LOGIN_PASSWORD; echo
export LOGIN_PASSWORD
export JWT_TOKEN=$(./build/client tls 8443 /login)
unset LOGIN_PASSWORD
./build/client tls 8443 /profile
./build/client tls 8443 /admin
```

Профиль возвращает 200, административный раздел — 403. Для проверки доступа администратора:

```bash
unset JWT_TOKEN
export LOGIN_USER=admin
read -rs -p 'Admin password: ' LOGIN_PASSWORD; echo
export LOGIN_PASSWORD
export JWT_TOKEN=$(./build/client tls 8443 /login)
unset LOGIN_PASSWORD
./build/client tls 8443 /admin
unset JWT_TOKEN LOGIN_USER
```

Администратор получает 200. Токен подписывается HMAC-SHA256 и действует 15 минут. Сервер проверяет подпись, фиксированный алгоритм, срок действия, издателя и роль. Токены передаются в заголовке `Authorization: Bearer`. При неверном токене сервер возвращает 401, при недостаточных правах — 403.

## Сравнение TLS и обычного TCP

| Параметр | TCP | TLS |
| --- | --- | --- |
| Передача данных | Открытый текст | Зашифрованные данные |
| Проверка сервера | Нет | Цепочка сертификатов и имя хоста |
| Целостность | Нет криптографической защиты | Криптографическая проверка |
| Установка соединения | TCP | TCP и TLS handshake |
| Ввод-вывод | `send`, `recv` | `SSL_write`, `SSL_read` |
| JWT и пароли | Запрещены в этой программе | Передаются по защищённому каналу |

При запуске теста оба сервера вернули одинаковый ответ. TLS-клиент успешно проверил сертификат от локального CA, отклонил неверное имя и недоверенный сертификат. Также проверены ошибки 401 и 403, вход обеих ролей и успешный доступ администратора.

Это локальный учебный пример, а не готовый производственный HTTP-сервер. Он слушает только `127.0.0.1`, поддерживает ограниченный набор HTTP-запросов и использует временные пароли из переменных окружения вместо базы пользователей. Для реального приложения потребуются хранение хешей паролей, ограничение попыток входа, полноценный HTTP-парсер и управление отзывом токенов.

Эссе находится в файле `essay.md`.
