'use strict';

const $ = id => document.getElementById(id);
const labels = {
  ONLINE: 'Доступен', DEGRADED: 'Частично доступен', 'HIGH LATENCY': 'Высокая задержка',
  OFFLINE: 'Недоступен', 'CONFIG ERROR': 'Ошибка конфигурации', UNKNOWN: 'Не определено',
  OK: 'Доступен', FAILED: 'Ошибка', RESTRICTED: 'Ограничен',
  'INVALID RESPONSE': 'Некорректный ответ', 'NOT CHECKED': 'Не проверен',
};
const diagnostics = {
  CONNECTED: 'Подключён', CONFIRMED: 'Подтверждён', 'PEER REACHED': 'Сертификат получен',
  UNCONFIRMED: 'Не подтверждён', VALID: 'Проверен', 'VERIFICATION FAILED': 'Ошибка проверки',
  OBSERVED: 'Получен', 'NOT OBSERVED': 'Не получен', 'HTTP RESPONSE': 'HTTP-ответ',
  TIMEOUT: 'Таймаут', 'SOCKS FAILURE': 'Ошибка SOCKS', 'CONNECTION RESET': 'Соединение сброшено',
  'TLS HANDSHAKE FAILED': 'Ошибка TLS', 'TLS VERIFICATION FAILED': 'Ошибка сертификата',
  'NETWORK ERROR': 'Ошибка сети', 'IP LITERAL': 'IP-адрес',
};
const detailMessages = {
  'Unsupported or invalid balancer configuration': 'Балансировщик распознан, но его настройки или участники не поддерживаются.',
  'Both IP checks succeeded': 'Оба независимых источника подтвердили внешний IP.',
  'Partial verification or required service failure': 'Проверка пройдена частично: ответил один источник IP или не прошёл обязательный сервис.',
  'IP checks succeeded and latency exceeds the threshold': 'Внешний IP подтверждён, задержка превышает установленный порог.',
  'No TLS or HTTP response through tunnel': 'Нет подтверждённого ответа через VPN. Прямые подключения не подтверждают работу узла.',
  'IP verification incomplete with observed traffic': 'Через VPN получены ответы, но внешний IP определить не удалось. Ошибка IP-сервиса не означает, что туннель отключён.',
  'IP verification did not finish': 'Проверка внешнего IP не завершена.',
  'Unsupported or invalid configuration': 'Неподдерживаемая или некорректная конфигурация подключения.',
  'Invalid endpoint configuration': 'Xray отклонил конфигурацию подключения.',
  'Xray could not start or exited': 'Xray не запустился или завершился во время проверки.',
};
const checkKinds = {head: 'заголовки HTTPS', content: 'содержимое страницы', json: 'JSON-ответ', http: 'HTTP-статус', media: 'частичная загрузка', gemini: 'API Gemini'};
const routeLabels = {PROXY: 'Через VPN', DIRECT: 'Напрямую с сервера', BLOCK: 'Заблокирован правилом', UNKNOWN: 'Не подтверждён'};
const rank = {OFFLINE: 0, 'CONFIG ERROR': 1, DEGRADED: 2, UNKNOWN: 3, 'HIGH LATENCY': 4, ONLINE: 5};
let snapshot = null;
let statusFilter = 'all';
let selected = null;
let lastCycle = '';
let inFlight = false;
let failed = false;
let notificationSettings = null;
let notificationBusy = false;

function el(tag, className = '', text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function text(id, value) { $(id).textContent = value; }
function fmt(value) { return Number(value).toLocaleString('ru-RU'); }
function ms(value) { return value == null ? '—' : `${fmt(Math.round(value))} мс`; }
function clock(value) {
  return value ? new Date(value).toLocaleTimeString('ru-RU', {hour: '2-digit', minute: '2-digit'}) : '—';
}
function fullDate(value) { return value ? new Date(value).toLocaleString('ru-RU') : '—'; }
function subscriptionTitle(id) { return snapshot?.subscription_titles?.[id] || id; }
function identity(row) { return `${row.subscription}/${row.key}`; }
function badge(status) {
  const type = ['ONLINE', 'OK'].includes(status) ? '' : ['OFFLINE', 'CONFIG ERROR', 'FAILED', 'INVALID RESPONSE'].includes(status) ? 'bad' : ['UNKNOWN', 'NOT CHECKED'].includes(status) ? 'unknown' : 'warn';
  const node = el('span', `status ${type}`);
  const dot = el('span', 'dot');
  dot.setAttribute('aria-hidden', 'true');
  node.append(dot, document.createTextNode(labels[status] || status || 'Нет данных'));
  return node;
}
function icon(path) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const shape = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  shape.setAttribute('d', path);
  svg.append(shape);
  return svg;
}
function updateOptions(id, values, placeholder) {
  const select = $(id);
  const chosen = select.value;
  select.replaceChildren(new Option(placeholder, ''));
  [...new Set(values.filter(Boolean))].sort().forEach(value => select.add(new Option(value, value)));
  if ([...select.options].some(option => option.value === chosen)) select.value = chosen;
}
function updateSummary() {
  const cycle = snapshot.cycle;
  const rows = cycle?.results || [];
  const subscriptions = Object.entries(cycle?.subscriptions || {});
  const online = rows.filter(row => row.status === 'ONLINE').length;
  const problems = rows.length - online;
  text('nav-count', cycle ? fmt(rows.length) : '—');
  text('nav-subs', cycle ? fmt(subscriptions.length) : '—');
  text('online-count', cycle ? fmt(online) : '—');
  text('total-count', cycle ? `/ ${fmt(rows.length)}` : '');
  text('problem-count', cycle ? fmt(problems) : '—');
  text('fresh-count', cycle ? fmt(subscriptions.filter(([, fresh]) => fresh).length) : '—');
  text('subs-count', cycle ? `/ ${fmt(subscriptions.length)}` : '');
  $('online-percent').hidden = !rows.length;
  text('online-percent', rows.length ? `${Math.round(100 * online / rows.length)}%` : '');
  text('finished', clock(cycle?.finished_at));
  text('finished-date', cycle ? new Date(cycle.finished_at).toLocaleDateString('ru-RU', {day: 'numeric', month: 'long', year: 'numeric'}) : 'Результатов пока нет');
  text('duration', cycle ? `за ${fmt(Math.round((new Date(cycle.finished_at) - new Date(cycle.started_at)) / 1000))} с` : '');
  text('attention-count', fmt(problems));
  $('attention-count').hidden = !problems;
  text('interval', `Цикл каждые ${fmt(snapshot.interval_seconds / 60)} мин`);
  updateTiming();
}
function updateTiming() {
  if (!snapshot) return;
  const cycle = snapshot.cycle;
  const scan = snapshot.scan || {};
  const overdue = cycle && Date.now() - new Date(cycle.finished_at) > 2 * snapshot.interval_seconds * 1000;
  $('stale').hidden = !overdue;
  text('stale', 'Результаты устарели: завершённой проверки не было больше двух интервалов. Проверьте работу чекера.');
  text('engine-state', failed ? 'Нет связи с монитором' : scan.running ? 'Проверка выполняется' : overdue ? 'Проверка задерживается' : 'Чекер подключён');
  $('engine-dot').className = `dot${failed ? ' error' : overdue ? ' warning' : ''}`;
  if (scan.running) {
    text('next-scan', `Проверка идёт с ${clock(scan.started_at)}`);
  } else {
    const next = scan.next_at || cycle?.next_at;
    text('next-scan', next ? `Следующая проверка в ${clock(next)}` : 'Ожидаем первую проверку');
  }
}
function renderRows() {
  const cycle = snapshot?.cycle;
  const all = cycle?.results || [];
  const search = $('search').value.trim().toLocaleLowerCase('ru-RU');
  const rows = all.filter(row =>
    (statusFilter !== 'attention' || row.status !== 'ONLINE') &&
    (!$('subscription-filter').value || row.subscription === $('subscription-filter').value) &&
    (!$('protocol-filter').value || row.protocol === $('protocol-filter').value) &&
    (!search || [row.name, row.server, row.country, row.protocol, row.transport, subscriptionTitle(row.subscription)].join(' ').toLocaleLowerCase('ru-RU').includes(search))
  );
  rows.sort((a, b) => {
    if ($('sort').value === 'latency') return (a.latency_ms ?? Infinity) - (b.latency_ms ?? Infinity) || String(a.name).localeCompare(String(b.name), 'ru');
    if ($('sort').value === 'attention') return (rank[a.status] ?? 3) - (rank[b.status] ?? 3) || String(a.name).localeCompare(String(b.name), 'ru');
    return String(a.name).localeCompare(String(b.name), 'ru');
  });
  const fragment = document.createDocumentFragment();
  rows.forEach(row => {
    const tr = el('tr');
    const cell = el('td');
    const node = el('div', 'node-identity');
    const description = el('div', 'identity-text');
    const name = el('span', 'node-name', row.name);
    name.title = row.name;
    const subtitle = el('span', 'node-subtitle');
    subtitle.append(document.createTextNode(row.protocol === 'balancer' ? 'Балансировщик' : (row.protocol || '—').toUpperCase()), el('span', 'separator', '·'), document.createTextNode(row.balancer ? `${row.balancer.member_count} участников · ${row.balancer.strategy}` : row.server || 'Адрес не определён'));
    subtitle.title = `${subscriptionTitle(row.subscription)} · ${row.transport || '—'} · ${row.security || '—'}`;
    description.append(name, subtitle);
    node.append(description);
    cell.append(node);
    const state = el('td');
    state.append(badge(row.status));
    const latency = el('td', 'latency-cell');
    const latencyValue = el('span', 'latency', row.latency_ms == null ? '—' : fmt(Math.round(row.latency_ms)));
    if (row.latency_ms != null) latencyValue.append(el('small', '', 'мс'));
    latency.append(latencyValue);
    const services = el('td', 'services-cell');
    const health = el('div', 'service-health');
    const marks = el('span', 'service-marks');
    const checks = row.services || [];
    checks.slice(0, 8).forEach(service => {
      const mark = el('span', `service-mark${service.status === 'OK' ? '' : service.status === 'NOT CHECKED' ? ' unknown' : ' bad'}`);
      mark.title = `${service.name}: ${labels[service.status] || service.status}`;
      marks.append(mark);
    });
    marks.setAttribute('aria-hidden', 'true');
    health.append(marks, el('span', '', checks.length ? `${checks.filter(service => service.status === 'OK').length}/${checks.length}` : 'Нет проверок'));
    services.append(health);
    const action = el('td');
    const button = el('button', 'icon-button');
    button.type = 'button';
    button.dataset.open = identity(row);
    button.setAttribute('aria-label', `Диагностика: ${row.name}`);
    button.append(icon('m9 5 7 7-7 7'));
    action.append(button);
    tr.append(cell, state, latency, services, action);
    fragment.append(tr);
  });
  $('nodes-body').replaceChildren(fragment);
  $('empty').hidden = rows.length > 0;
  $('reset-filters').hidden = !all.length;
  if (!rows.length) {
    text('empty-title', !snapshot ? 'Загружаем результаты' : !cycle ? 'Ожидаем первую проверку' : !all.length ? 'Подключений пока нет' : 'Ничего не найдено');
    text('empty-description', !snapshot ? 'Подключаемся к монитору.' : !cycle ? 'Результаты появятся автоматически после завершения первого цикла Xray.' : !all.length ? 'Проверьте состояние подписок: в последнем цикле нет подключений для проверки.' : 'Попробуйте другое имя, сервер или измените фильтры.');
  }
  text('result-count', cycle ? fmt(all.length) : '—');
  text('shown-count', cycle ? `Показано ${fmt(rows.length)} из ${fmt(all.length)} подключений` : 'Результаты пока не получены');
}
function renderSubscriptions() {
  const fragment = document.createDocumentFragment();
  const cycle = snapshot.cycle;
  Object.entries(cycle?.subscriptions || {}).forEach(([name, fresh]) => {
    const rows = cycle.results.filter(row => row.subscription === name);
    const node = el('article', 'subscription-row');
    const title = el('div');
    title.append(el('h3', '', subscriptionTitle(name)), el('p', '', fresh ? 'Подписка загружена в последнем цикле.' : 'Загрузка не удалась. Используется кеш, если он доступен.'));
    const stats = el('div', 'subscription-stats');
    const state = badge(fresh ? 'OK' : 'FAILED');
    state.lastChild.textContent = fresh ? 'Обновлена' : 'Ошибка обновления';
    stats.append(el('span', '', `${fmt(rows.filter(row => row.status === 'ONLINE').length)} / ${fmt(rows.length)} доступны`), state);
    node.append(title, stats);
    fragment.append(node);
  });
  if (!Object.keys(cycle?.subscriptions || {}).length) fragment.append(el('p', 'no-details', 'Подписки появятся после завершения первого цикла.'));
  $('subscriptions-list').replaceChildren(fragment);
}
function facts(entries) {
  const grid = el('dl', 'detail-grid');
  entries.forEach(([label, value]) => {
    const item = el('div');
    item.append(el('dt', '', label), el('dd', '', value == null || value === '' ? '—' : String(value)));
    grid.append(item);
  });
  return grid;
}
function renderDetails() {
  const spot = snapshot?.control?.last;
  const single = spot && spot.target === selected;
  const row = (single && spot.row) || snapshot?.cycle?.results.find(value => identity(value) === selected);
  text('recheck-note', snapshot?.control?.busy ? 'Выполняется проверка…' : single ? (spot.error ? 'Не удалось выполнить проверку. Попробуйте позже.' : spot.row ? 'Отдельная проверка · ' + fullDate(spot.at) : 'Узел отсутствует в источнике') : '');
  $('recheck').disabled = !snapshot?.control || snapshot.control.busy;
  if (!row) {
    $('details').close();
    selected = null;
    return;
  }
  text('detail-title', row.name);
  const meta = el('div', 'detail-meta');
  meta.append(badge(row.status), el('span', '', row.balancer ? `Балансировщик · ${row.balancer.strategy} · ${row.balancer.member_count} участников` : `${(row.protocol || '—').toUpperCase()} · ${row.transport || '—'} · ${row.security || '—'}`));
  $('detail-meta').replaceChildren(meta);
  const body = document.createDocumentFragment();
  body.append(facts([
    ['Сервер', row.server_port ? `${row.server}:${row.server_port}` : row.server], ['Страна', row.country], ['Подписка', subscriptionTitle(row.subscription)], ['Внешний IP', row.exit_ip],
    ['Задержка проверки IP', ms(row.latency_ms)], ['Данные подписки', row.fresh ? 'Обновлены' : 'Кеш / ошибка загрузки'],
    ['Сеть выхода', [row.asn, row.asn_org].filter(Boolean).join(' ') || '—'], ['Страна выхода', row.geo_country || '—'],
    ['Проверено', fullDate(single && spot.row ? spot.at : snapshot.cycle.finished_at)], ['Попыток проверки IP', row.attempts],
  ]));
  if (row.detail) body.append(el('p', 'notice warning', detailMessages[row.detail] || row.detail));
  if (row.balancer) {
    const group = el('section', 'detail-section');
    group.append(el('h3', '', 'Балансировщик Xray'));
    group.append(facts([['Стратегия', row.balancer.strategy], ['Участников', row.balancer.member_count],
      ['Наблюдавшиеся IP', (row.exit_ips || [row.exit_ip]).filter(Boolean).join(', ')]]));
    const members = el('details');
    members.append(el('summary', '', `Участники (${row.balancer.member_count})`));
    const list = el('ul');
    for (const member of row.balancer.members) {
      const item = el('li');
      item.append(el('strong', '', member.name), document.createTextNode(` · ${member.server}:${member.port || '—'} · ${member.protocol}`));
      list.append(item);
    }
    members.append(list);
    group.append(members);
    body.append(group);
  }
  if (row.shared_probe) body.append(el('p', 'ctl-note', `Подключение совпадает по адресу и параметрам с «${row.shared_probe.name}». Использован результат общей проверки.`));
  if (row.services_shared) body.append(el('p', 'ctl-note', `Сайты уже проверены в этом цикле для выходного IP ${row.services_ip}. Результат использован повторно; само подключение проверено отдельно.`));

  [['Проверки внешнего IP', row.health_checks || []], ['Доступность сервисов', row.services || []]].forEach(([title, checks]) => {
    const section = el('section', 'detail-section');
    section.append(el('h3', '', title));
    if (!checks.length) section.append(el('p', 'no-details', 'Нет результатов в этом цикле.'));
    const providerAttempts = new Map();
    checks.forEach((check, index) => {
      const item = el('div', 'diagnostic');
      const heading = el('div', 'diagnostic-heading');
      const provider = check.provider || index + 1;
      const attempt = check.attempt || (providerAttempts.get(provider) || 0) + 1;
      providerAttempts.set(provider, attempt);
      heading.append(el('h4', '', check.name || `Источник IP ${provider} · попытка ${attempt}`), badge(check.status));
      item.append(heading);
      if (check.kind) item.append(el('small', '', `${check.required ? 'Обязательная' : 'Дополнительная'} проверка · ${checkKinds[check.kind] || check.kind}`));
      if (check.source) item.append(el('small', '', check.source));
      if (check.http_status === 403) item.append(el('p', 'ctl-note', 'Сайт отклонил запрос (HTTP 403). Причину отказа этот код не сообщает.'));
      if (check.http_status === 429) item.append(el('p', 'ctl-note', 'Сайт ограничил частоту запросов (HTTP 429).'));
      const timings = check.timings || {};
      item.append(facts([
        ['Маршрут', routeLabels[check.route] || 'Не записан в этом цикле'],
        ['HTTP', check.http_status || 'Нет ответа'], ['Полное время', ms(check.latency_ms ?? timings.total_ms)],
        ...(check.kind ? [['DNS через туннель', labels[check.dns] || diagnostics[check.dns] || check.dns]] : []),
      ]));
      const connection = check.connection || {};
      const detail = el('details');
      detail.append(el('summary', '', 'Этапы соединения'));
      detail.append(facts([
        ['Локальный SOCKS', diagnostics[connection.proxy] || connection.proxy],
        ['Удалённое соединение', diagnostics[connection.target] || connection.target],
        ['TLS', diagnostics[connection.tls] || connection.tls],
        ['Результат', diagnostics[connection.outcome] || connection.outcome],
        ['SOCKS', ms(timings.socks_ms)], ['TLS', ms(timings.tls_ms)], ['Первый байт', ms(timings.http_ms)],
      ]));
      item.append(detail);
      section.append(item);
    });
    body.append(section);
  });
  body.append(el('p', 'section-note', 'Время SOCKS относится к локальному процессу Xray. Доступность сервиса отражает результат настроенного HTTPS-запроса.'));
  $('detail-body').replaceChildren(body);
}
function setView() {
  const titles = {nodes: 'Подключения', subscriptions: 'Подписки', notifications: 'Уведомления',
    map: 'Карта', history: 'История', matrix: 'Матрица сервисов', routing: 'Маршруты Happ', schedule: 'Расписание'};
  const view = Object.hasOwn(titles, location.hash.slice(1)) ? location.hash.slice(1) : 'nodes';
  const title = titles[view];
  Object.keys(titles).forEach(name => { $(name + '-view').hidden = name !== view; });
  document.querySelector('.summary').hidden = view !== 'nodes';
  renderAnalytics(view);
  controls.view(view);
  text('page-title', title);
  text('breadcrumb', title);
  text('page-description', {
    map: 'Координаты выхода по IP или приблизительная позиция по стране.',
    history: 'Доступность и средняя задержка по завершённым циклам.',
    matrix: 'Выберите сервис или откройте узел для диагностики.',
    routing: 'Правила для доменов и IP применятся при следующей проверке.',
    schedule: 'Частота автоматических проверок всех подписок.',
    nodes: 'Доступность узлов и сервисов через VPN.',
    subscriptions: 'Состояние источников и актуальность подключений.',
    notifications: 'Инциденты, восстановления и сводки в Telegram.',
  }[view]);
  document.title = `${title} · VPN Monitor`;
  document.querySelectorAll('[data-view]').forEach(link => {
    const active = link.dataset.view === view;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  if (view === 'notifications' && !notificationsDirty()) loadNotifications();
}
function notificationValues() {
  return {enabled: $('notification-enabled').checked, reports: $('notification-reports').checked,
    incidents_after: Number($('notification-threshold').value)};
}
function notificationsDirty() {
  if (!notificationSettings) return false;
  const value = notificationValues();
  return ['enabled', 'reports', 'incidents_after'].some(key => value[key] !== notificationSettings[key]);
}
function notificationFeedback(message, failed = false) {
  text('notification-feedback', message);
  $('notification-feedback').classList.toggle('failed', failed);
}
function showNotificationSettings(value) {
  notificationSettings = value;
  $('notification-enabled').checked = value.enabled;
  $('notification-reports').checked = value.reports;
  $('notification-threshold').value = String(value.incidents_after);
  const state = badge(value.configured ? 'OK' : 'NOT CHECKED');
  state.lastChild.textContent = value.configured ? 'Бот настроен' : 'Бот не настроен';
  state.id = 'telegram-state';
  $('telegram-state').replaceWith(state);
  text('telegram-help', value.configured
    ? 'Бот и получатель заданы в конфигурации сервера. Настройки применяются без перезапуска.'
    : 'Для отправки задайте TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID в .env и перезапустите контейнер. Здесь можно заранее сохранить настройки.');
}
async function notificationRequest(method = 'GET', value) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch('/api/notifications', {method, signal: controller.signal, cache: 'no-store',
      headers: {'Content-Type': 'application/json', 'X-VPN-Monitor': '1'},
      ...(value ? {body: JSON.stringify(value)} : {}),
    });
    if (!response.ok) throw new Error('Unable to access notification settings');
    return await response.json();
  } finally { clearTimeout(timer); }
}
async function loadNotifications() {
  if (notificationBusy) return;
  notificationBusy = true;
  $('notification-fields').disabled = true;
  $('save-notifications').disabled = true;
  notificationFeedback('Загрузка настроек…');
  try {
    showNotificationSettings(await notificationRequest());
    notificationFeedback('');
  } catch {
    notificationFeedback('Не удалось загрузить настройки. Повторите кнопкой «Обновить данные».', true);
  } finally {
    notificationBusy = false;
    $('notification-fields').disabled = !notificationSettings;
    $('save-notifications').disabled = !notificationsDirty();
  }
}
async function saveNotifications(event) {
  event.preventDefault();
  if (notificationBusy || !notificationsDirty()) return;
  const value = notificationValues();
  if (!Number.isInteger(value.incidents_after) || value.incidents_after < 1 || value.incidents_after > 20) {
    notificationFeedback('Выберите порог от 1 до 20 проверок.', true);
    $('notification-threshold').focus();
    return;
  }
  notificationBusy = true;
  $('notification-fields').disabled = true;
  $('save-notifications').disabled = true;
  $('notification-form').setAttribute('aria-busy', 'true');
  notificationFeedback('Сохраняем настройки…');
  try {
    showNotificationSettings(await notificationRequest('POST', value));
    notificationFeedback('Настройки сохранены.');
  } catch {
    notificationFeedback('Не удалось подтвердить сохранение. Ваш выбор сохранён на экране; попробуйте ещё раз.', true);
  } finally {
    notificationBusy = false;
    $('notification-form').removeAttribute('aria-busy');
    $('notification-fields').disabled = false;
    $('save-notifications').disabled = !notificationsDirty();
  }
}

async function refresh() {
  if (inFlight) return;
  inFlight = true;
  $('refresh').disabled = true;
  $('refresh').setAttribute('aria-busy', 'true');
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch('/api/status', {cache: 'no-store', signal: controller.signal});
    if (!response.ok) throw new Error('status');
    const data = await response.json();
    if (!Number.isFinite(data.interval_seconds) || !(data.cycle === null || (Array.isArray(data.cycle?.results) && data.cycle.subscriptions))) throw new Error('data');
    const checkChanged = JSON.stringify(snapshot?.control) !== JSON.stringify(data.control);
    snapshot = data;
    controls.sync(data);
    if (checkChanged && $('details').open) renderDetails();
    failed = false;
    $('error').hidden = true;
    text('sync-note', `Обновлено в ${clock(new Date())}`);
    $('sync-dot').className = 'dot';
    updateSummary();
    const signature = JSON.stringify([snapshot.cycle, snapshot.subscription_titles]);
    if (signature !== lastCycle) {
      lastCycle = signature;
      updateOptions('subscription-filter', Object.keys(snapshot.cycle?.subscriptions || {}), 'Все подписки');
      for (const option of $('subscription-filter').options) {
        if (option.value) option.textContent = subscriptionTitle(option.value);
      }
      updateOptions('protocol-filter', (snapshot.cycle?.results || []).map(row => row.protocol), 'Все протоколы');
      for (const option of $('protocol-filter').options) if (option.value === 'balancer') option.textContent = 'Балансировщик';
      // Preserve keyboard focus when a new cycle replaces table rows.
      const focused = document.activeElement?.dataset.open;
      renderRows();
      if (focused && !$('details').open) [...document.querySelectorAll('[data-open]')].find(button => button.dataset.open === focused)?.focus();
      renderSubscriptions();
      renderAnalytics(location.hash.slice(1));
      if ($('details').open) renderDetails();
    }
  } catch {
    failed = true;
    $('error').hidden = false;
    text('error', snapshot ? 'Не удалось обновить данные. На экране последние полученные результаты. Повторите загрузку кнопкой «Обновить данные».' : 'Нет связи с монитором. Проверьте, запущен ли чекер, и нажмите «Обновить данные».');
    if (!snapshot) {
      text('empty-title', 'Монитор недоступен');
      text('empty-description', 'Результаты не получены. После восстановления связи экран обновится автоматически.');
    }
    text('sync-note', 'Нет связи');
    $('sync-dot').className = 'dot error';
    updateTiming();
  } finally {
    clearTimeout(timeout);
    $('refresh').disabled = false;
    $('refresh').removeAttribute('aria-busy');
    inFlight = false;
  }
}
$('refresh').addEventListener('click', () => {
  refresh();
  if (location.hash === '#notifications' && !notificationsDirty()) loadNotifications();
});
for (let count = 1; count <= 20; count++) {
  $('notification-threshold').add(new Option(String(count), String(count)));
}
$('notification-form').addEventListener('submit', saveNotifications);
$('notification-form').addEventListener('change', () => {
  $('save-notifications').disabled = notificationBusy || !notificationsDirty();
  notificationFeedback(notificationsDirty() ? 'Есть несохранённые изменения.' : '');
});
$('search').addEventListener('input', renderRows);
['subscription-filter', 'protocol-filter', 'sort'].forEach(id => $(id).addEventListener('change', renderRows));
document.querySelectorAll('[data-status]').forEach(button => button.addEventListener('click', () => {
  statusFilter = button.dataset.status;
  document.querySelectorAll('[data-status]').forEach(value => {
    value.classList.toggle('selected', value === button);
    value.setAttribute('aria-pressed', String(value === button));
  });
  renderRows();
}));
$('reset-filters').addEventListener('click', () => {
  $('search').value = '';
  $('subscription-filter').value = '';
  $('protocol-filter').value = '';
  document.querySelector('[data-status="all"]').click();
  $('search').focus();
});
let detailOpener;
$('main').addEventListener('click', event => {
  const button = event.target.closest('[data-open]');
  if (!button) return;
  detailOpener = button;
  selected = button.dataset.open;
  renderDetails();
  $('details').showModal();
});
document.querySelector('.skip').addEventListener('click', event => {
  event.preventDefault();
  $('main').focus();
  $('main').scrollIntoView();
});
$('close-details').addEventListener('click', () => $('details').close());
$('details').addEventListener('click', event => {
  if (event.target !== $('details')) return;
  const rect = $('details').getBoundingClientRect();
  if (event.clientX < rect.left || event.clientX > rect.right) $('details').close();
});
$('details').addEventListener('close', () => {
  const opener = [...document.querySelectorAll('[data-open]')].find(button => button.dataset.open === selected);
  (detailOpener?.isConnected ? detailOpener : opener?.offsetWidth ? opener : $('main')).focus();
});
window.addEventListener('hashchange', setView);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
setInterval(() => { if (!document.hidden) refresh(); }, 30000);
setInterval(updateTiming, 15000);
controls.start();
setView();
refresh();
