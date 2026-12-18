'use strict';

const controls = (() => {
  let editingSubscription = null;
  let tab, requestId = 0, checking = false, poll, installEvent;
  const configTabs = ['schedule','routing','subscriptions'];
  const feedback = (msg = '', error = false) => {
    const node = $('ctl-feedback');
    node.hidden = !msg;
    node.classList.toggle('ctl-error', error);
    node.textContent = msg;
  };

  async function api(endpoint, value) {
    const response = await fetch('/api/' + endpoint, value ? {
      method: 'POST', headers: {'Content-Type':'application/json','X-VPN-Monitor':'1'},
      body: JSON.stringify(value),
    } : {cache:'no-store'});
    if (response.status === 409) throw new Error('Проверка уже запущена.');
    if (response.status === 400) throw new Error('Проверьте значения полей.');
    if (!response.ok) throw new Error('Сервер не смог обработать запрос.');
    return response.json();
  }

  function button(title, action) {
    const b = el('button', 'button', title);
    b.type = 'button';
    b.onclick = action;
    return b;
  }

  function edit(sub = null) {
    $('sub-form').reset();
    $('sub-form').hidden = false;
    text('sub-title', sub ? 'Изменить подписку' : 'Новая подписка');
    editingSubscription = sub?.id || null;
    $('sub-url').required = !sub;
    text('url-hint', sub ? 'Оставьте поле пустым, чтобы сохранить текущую ссылку. При замене название загрузится заново.' :
      'Название загрузится из подписки. Ссылка хранится приватно и не отображается после сохранения.');
    $('sub-url').focus();
    feedback();
  }

  function rule(action = 'Proxy', type = 'Sites', value = '') {
    const row = el('div', 'ctl-rule');
    function dropdown(label, pairs, selectedValue) {
      const field = el('select');
      field.setAttribute('aria-label', label);
      for (const [k,v] of pairs) field.add(new Option(v,k));
      field.value = selectedValue;
      row.append(field);
      return field;
    }
    dropdown('Маршрут', [['Block','Блокировать'],['Proxy','VPN'],['Direct','Напрямую']], action);
    const kind = dropdown('Условие', [['Sites','Домен'],['Ip','IP / CIDR']], type);
    const field = el('input');
    field.required = true;
    field.setAttribute('aria-label','Значение правила');
    field.value = value;
    kind.onchange = () => {field.placeholder = kind.value === 'Sites' ? 'domain:example.org' : '192.0.2.0/24';};
    kind.onchange();
    row.append(field, button('Удалить', () => {row.remove(); $('add-rule').focus();}));
    $('rules').append(row);
    return field;
  }

  function populate(data) {
    document.querySelectorAll('[data-reset]').forEach(b => {b.hidden = !data.overrides.includes(b.dataset.reset);});
    const unit = [3600,60,1].find(v => data.interval % v === 0);
    $('period').value = data.interval / unit;
    $('unit').value = unit;
    $('sub-form').hidden = true;
    $('sub-form').reset();
    const list = $('configured-subs');
    list.replaceChildren();
    for (const sub of data.subscriptions) {
      const item = el('div','ctl-item');
      const name = el('strong','',sub.title || sub.id);
      const editButton = button('Изменить', () => edit(sub));
      editButton.setAttribute('aria-label', 'Изменить подписку ' + (sub.title || sub.id));
      item.append(name,editButton,button('Удалить', () => {
        if (confirm('Исключить подписку «' + (sub.title || sub.id) + '» из следующих проверок?')) save({action:'delete', id:sub.id});
      }));
      list.append(item);
    }
    if (!list.childElementCount) list.append(el('p','ctl-note','Нет активных подписок. Добавьте ссылку на подписку.'));
    const profile = data.routing;
    $('route-default').value = !profile ? 'off' : profile.GlobalProxy ? 'proxy' : 'direct';
    $('strategy').value = profile?.DomainStrategy || 'AsIs';
    $('rules').replaceChildren();
    for (const action of ['Block','Proxy','Direct']) {
      for (const field of ['Sites','Ip']) {
        for (const value of profile?.[action+field] || []) rule(action,field,value);
      }
    }
    routeMode();
  }

  function routeMode() {
    const off = $('route-default').value === 'off';
    $('strategy').disabled = off;
    $('rules').hidden = off;
    $('rules').querySelectorAll('input').forEach(input => {input.disabled = off;});
  }

  async function configure(value) {
    const current = ++requestId;
    const container = $(tab+'-view');
    container.inert = true;
    if (value?.url && ['add','edit'].includes(value.action)) feedback('Загружаем подписку и название…');
    try {
      const data = await api('control', value);
      if (requestId !== current) return;
      populate(data);
      feedback(value ? 'Настройки сохранены.' : '');
      if (value) {
        const status = $('ctl-feedback');
        status.tabIndex = -1;
        status.focus({preventScroll:true});
        status.scrollIntoView({block:'nearest',behavior:'smooth'});
        refresh();
      }
    } catch (e) {
      if (requestId !== current) return;
      const hint = tab === 'routing' ? ' Допустимы домены, IP, CIDR, geoip и geosite.' :
        tab === 'subscriptions' ? ' Проверьте HTTPS-ссылку и доступность подписки.' : '';
      feedback((value ? 'Не удалось сохранить. ' : 'Не удалось загрузить настройки. ') + e.message + hint, true);
      if (!value) {
        const status = $('ctl-feedback');
        const retry = button('Повторить загрузку', () => configure());
        status.append(document.createTextNode(' '), retry);
        status.tabIndex = -1;
        status.focus({preventScroll:true});
        status.scrollIntoView({block:'nearest',behavior:'smooth'});
      }
    } finally {
      container.inert = false;
    }
  }
  function save(value) { return configure(value); }

  function view(name) {
    if (tab !== name) {
      ++requestId;
      $('sub-url').value = '';
      tab = name;
      feedback();
      if (configTabs.includes(name)) configure();
    }
  }

  async function check(target) {
    if (checking) return;
    checking = true;
    const message = target ? 'recheck-note' : 'check-feedback';
    $(message).hidden = false;
    $('check-now').disabled = $('recheck').disabled = true;
    try {
      await api('check',{target});
      text(message,'Запрос принят. Ожидаем результат…');
      clearTimeout(poll);
      poll = setTimeout(refresh, 800);
    } catch (error) {
      text(message, 'Не удалось запустить. ' + error.message);
      $('check-now').disabled = $('recheck').disabled = false;
    } finally {
      checking = false;
    }
  }

  function sync(data) {
    const busy = !!data.control?.busy;
    $('check-now').disabled = $('recheck').disabled = !data.control || busy || checking;
    text('check-now', busy ? 'Идёт проверка…' : 'Проверить сейчас');
    const last = data.control?.last;
    if (!busy) {
      if (last?.error) {
        const target = last.target === selected;
        const message = target ? 'recheck-note' : 'check-feedback';
        $(message).hidden = false;
        text(message, 'Не удалось выполнить проверку. Попробуйте позже.');
      } else $('check-feedback').hidden = true;
    }
    clearTimeout(poll);
    if (busy) poll = setTimeout(refresh, 4000);
  }

  function start() {
    $('check-now').onclick = () => check(null);
    $('recheck').onclick = () => check(selected);
    $('add-sub').onclick = () => edit();
    $('cancel-sub').onclick = () => {
      $('sub-form').reset();
      $('sub-form').hidden = true;
      $('add-sub').focus();
    };
    $('sub-form').onsubmit = event => {
      event.preventDefault();
      save({action: editingSubscription ? 'edit' : 'add',
        ...(editingSubscription ? {id: editingSubscription} : {}), url: $('sub-url').value.trim()});
    };
    $('schedule-form').onsubmit = event => {
      event.preventDefault();
      const seconds = Number($('period').value) * Number($('unit').value);
      if (seconds < 30 || seconds > 86400) return feedback('Допустимый интервал от 30 секунд до 24 часов.', true);
      save({action:'interval', seconds});
    };
    $('add-rule').onclick = () => {
      if ($('route-default').value === 'off') $('route-default').value = 'proxy';
      routeMode();
      rule().focus();
    };
    $('route-default').onchange = routeMode;
    $('import-route').onclick = () => {
      const profile = prompt('Ссылка happ://routing/add/… или happ://routing/onadd/…');
      if (profile && confirm('Заменить текущие правила и применить профиль? Прямые маршруты раскрывают IP хоста.')) save({action:'routing',profile:profile.trim()});
    };
    $('route-form').onsubmit = event => {
      event.preventDefault();
      const mode = $('route-default').value;
      const profile = {GlobalProxy:mode === 'proxy',DomainStrategy:$('strategy').value};
      for (const row of $('rules').children) {
        const [action,field,input] = row.children;
        (profile[action.value+field.value] ||= []).push(input.value.trim());
      }
      if ((mode === 'direct' || (mode !== 'off' && (profile.DirectSites || profile.DirectIp))) &&
          !confirm('Сайты с прямым маршрутом увидят IP хоста. Применить настройки?')) return;
      save({action:'routing',profile:mode === 'off' ? null : profile});
    };
    document.querySelectorAll('[data-reset]').forEach(b => {
      b.onclick = () => {
        if (confirm('Удалить настройки этого раздела и вернуть значения из файла?')) save({action:'reset',field:b.dataset.reset});
      };
    });
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
    window.addEventListener('beforeinstallprompt', event => {
      event.preventDefault();
      installEvent = event;
      $('install').hidden = false;
    });
    $('install').onclick = () => {
      installEvent?.prompt();
      $('install').hidden = true;
    };
  }
  return {start, view, sync};
})();
