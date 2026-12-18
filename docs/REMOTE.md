# Удалённый доступ

По умолчанию панель доступна только локально. Для доступа через Интернет используйте Caddy и HTTPS. Нужны домен с DNS A/AAAA на сервер, доступные с Интернета порты 80 и 443 и Docker Compose.

1. В `.env` задайте `REMOTE_DOMAIN=monitor.example.org` и остальные обязательные переменные проекта.
2. Интерактивно создайте bcrypt-хеш пароля командой `docker run --rm -it caddy:2.10.2-alpine caddy hash-password`. Введите пароль в запросе Caddy; не передавайте пароль аргументом командной строки. Добавьте выведенный хеш в `.env` как `CADDY_BCRYPT_HASH='$2a$...'` (одинарные кавычки сохраняют `$`). Не публикуйте `.env` и не помещайте пароль в репозиторий.
3. Проверьте конфигурацию командой `docker compose -f compose.yml -f compose.remote.yml config --quiet`, чтобы секреты не попали в вывод. Запустите дополнительный профиль: `docker compose -f compose.yml -f compose.remote.yml up -d`.

Для отключения остановите сервис `docker compose -f compose.yml -f compose.remote.yml stop caddy`, затем удалите `CADDY_BCRYPT_HASH` и `REMOTE_DOMAIN` из `.env`. Не удаляйте volumes, если хотите сохранить сертификаты.

Ограничения: Basic Auth защищает панель общим логином `vpn-monitor`; этот доступ позволяет изменять настройки панели. Используйте уникальный длинный пароль и HTTPS; браузеры могут кешировать Basic Auth. Caddy закрывает `/metrics` и `/healthz`; метрики оставьте во внутренней сети Docker. Порты 80/443 должны быть свободны. После отключения входной сервис не публикуется, а локальный доступ на `127.0.0.1:8080` сохраняется.

## Вход через форму сайта (Nginx + systemd)

Альтернатива Caddy с Basic Auth: локальный сервис на стандартной библиотеке Python
показывает форму входа, а Nginx проверяет сессию перед доступом к панели и API.
Дополнительные Python-пакеты не нужны. Не запускайте одновременно два входных
прокси на портах 80/443.

Пример рассчитан на Debian/Ubuntu, пользователя `www-data`, установленный Nginx
с модулем `auth_request`, Certbot с плагином Nginx и проект в
`/opt/vpn-subscription-checker`. В Compose оставьте публикацию панели только на
`127.0.0.1:8080`. Порт `127.0.0.1:8081` нужен сервису авторизации.

1. Создайте DNS A-запись своего домена на сервер.
2. Выполните `sudo python3 deploy/auth/configure.py`. Укажите публичный HTTPS
   origin, логин и пароль. Скрипт интерактивно читает пароль и атомарно сохраняет
   только scrypt-хеш в `/etc/nodewatch-auth.json` с правами `root:www-data 0640`.
3. Установите службу:

   ```sh
   sudo cp deploy/auth/nodewatch-auth.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now nodewatch-auth
   ```

4. Скопируйте `deploy/auth/nginx.conf` в отдельный файл
   `/etc/nginx/sites-available/nodewatch`. Замените **оба** вхождения
   `nodewatch.fadminops.space` своим доменом. Включите сайт, проверьте конфигурацию
   и выпустите сертификат:

   ```sh
   sudo ln -s /etc/nginx/sites-available/nodewatch /etc/nginx/sites-enabled/nodewatch
   sudo nginx -t
   sudo systemctl reload nginx
   sudo certbot --nginx -d monitor.example.org --redirect
   ```

   Укажите свой домен вместо `monitor.example.org`. До выпуска сертификата
   форма намеренно не принимает вход по HTTP. Убедитесь, что настроено
   автоматическое продление сертификата.

При открытии панели появляется форма входа. Cookie имеет атрибуты `Secure`,
`HttpOnly`, `SameSite=Strict`, префикс `__Host-` и срок 12 часов. Сессии хранятся
в памяти; перезапуск службы завершает все сессии. Пункт «Выйти» в навигации
открывает подтверждение и удаляет сессию на сервере. Вход и выход проверяют
Origin. После 10 попыток входа с одного IP за 15 минут действует ограничение.
Nginx получает IP непосредственно от клиента; если перед ним стоит ещё один
прокси, настройте доверенные адреса Real IP явно.

Пароль можно сменить повторным запуском `configure.py` и командой
`sudo systemctl restart nodewatch-auth`. Метрики и health endpoint закрыты
публично. Секреты приложения остаются в приватном состоянии чекера.

Проверки:

```sh
python3 -m unittest tests.test_remote_auth -v
sudo systemctl status nodewatch-auth
sudo nginx -t
```

Проверьте в браузере: переход на форму без сессии, неверный пароль, успешный
вход, доступ к API и выход. `/metrics` и `/healthz` должны отвечать 404;
`/_auth` недоступен извне. При остановленном сервисе авторизации Nginx
не пропускает запросы к панели. Конфигурация рассчитана на корень отдельного
домена; размещение в подпапке не поддерживается.
