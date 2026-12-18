'use strict';

const renderAnalytics = (() => {
  let world, selectedCountry = '', service = '', search = '', scope = 'all', page = 0;
  let dismissMapTooltip;
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') dismissMapTooltip?.();
  });
  const regions = new Intl.DisplayNames('ru', {type: 'region'});
  const region = code => /^[A-Z]{2}$/.test(code) ? regions.of(code) : 'Без страны';

  function svg(tag, attrs, value) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k,v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (value !== undefined) node.textContent = value;
    return node;
  }
  function select(label, entries, value) {
    const node = el('select', 'an-field');
    node.setAttribute('aria-label', label);
    entries.forEach(([key,title]) => node.add(new Option(title, key)));
    node.value = value;
    return node;
  }
  function open(row) {
    const button = el('button', 'an-open', row.name);
    button.type = 'button';
    button.dataset.open = identity(row);
    button.append(el('small', '', subscriptionTitle(row.subscription)));
    return button;
  }
  function hint(value) { return el('p', 'an-hint', value); }
  function toolbar(title, ...items) {
    const node = el('div', 'an-tools');
    node.append(el('h2','',title), ...items);
    return node;
  }

  function matrix(root, rows) {
    const names = [...new Set(rows.flatMap(r => r.services.map(s => s.name)))];
    if (!names.includes(service)) service = '';
    if (!names.length) return root.append(hint('Проверки сервисов в этом цикле отсутствуют.'));
    const filter = select('Сервис', [['','Все сервисы'], ...names.map(n => [n,n])], service);
    const input = el('input','an-field');
    input.type = 'search';
    input.value = search;
    input.placeholder = 'Найти подключение…';
    input.setAttribute('aria-label', input.placeholder);
    const scroller = el('div','an-table');
    scroller.tabIndex = 0;
    scroller.setAttribute('role','region');
    scroller.setAttribute('aria-label','Матрица сервисов с горизонтальной прокруткой');
    const count = el('span','an-count');
    const pageSize = 40;
    const pager = el('div','an-tools an-pager');
    const back = el('button','button','Назад'), next = el('button','button','Далее');
    back.type = next.type = 'button';
    back.onclick = () => { page--; draw(); };
    next.onclick = () => { page++; draw(); };
    pager.append(back,next);
    count.setAttribute('role','status');
    root.append(toolbar('Сервисы', count, input, filter),
      hint('✓ Доступен     ! Ограничен     × Ошибка     ? Неверный ответ     — Нет проверки'), pager, scroller);

    const states = {OK:['✓','good'], RESTRICTED:['!','warn'], FAILED:['×','bad'], 'INVALID RESPONSE':['?','bad']};
    function draw() {
      const shown = rows.filter(r => [r.name,subscriptionTitle(r.subscription),r.server].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
      page = Math.max(0, Math.min(page, Math.ceil(shown.length/pageSize)-1));
      const start = page * pageSize;
      back.disabled = page === 0;
      next.disabled = start + pageSize >= shown.length;
      pager.hidden = shown.length <= pageSize;
      count.textContent = pager.hidden ? fmt(shown.length)+' из '+fmt(rows.length) : (start+1)+'–'+Math.min(start+pageSize,shown.length)+' из '+fmt(shown.length);
      if (!shown.length) return scroller.replaceChildren(hint('Нет совпадений. Измените запрос.'));
      const columns = service ? [service] : names;
      const table = el('table');
      table.append(el('caption','sr-only','Доступность сервисов по подключениям'));
      const head = table.createTHead().insertRow();
      for (const name of ['Подключение', ...columns]) {
        const th = el('th','',name);
        th.scope = 'col';
        head.append(th);
      }
      const body = table.createTBody();
      for (const row of shown.slice(start,start+pageSize)) {
        const tr = body.insertRow();
        const header = el('th');
        header.scope = 'row';
        header.append(open(row));
        tr.append(header);
        const services = new Map(row.services.map(s => [s.name, s]));
        for (const name of columns) {
          const item = services.get(name);
          const [mark,type] = Object.hasOwn(states, item?.status) ? states[item.status] : ['—','unknown'];
          const title = [labels[item?.status] || 'Нет данных', item?.http_status && 'HTTP ' + item.http_status,
            item?.latency_ms != null && ms(item.latency_ms)].filter(Boolean).join(' · ');
          const td = tr.insertCell();
          td.title = title;
          const sign = el('span', 'an-sign ' + type, mark);
          sign.setAttribute('aria-hidden','true');
          td.append(sign, el('span', service ? 'an-result' : 'sr-only', title));
        }
      }
      scroller.replaceChildren(table);
      scroller.scrollTo(0,0);
    }
    input.oninput = () => { search = input.value; page = 0; draw(); };
    filter.onchange = () => { service = filter.value; draw(); };
    draw();
  }

  function history(root, data) {
    if (!data.length) return root.append(hint('Графики появятся после первой завершённой проверки.'));
    const period = select('Период', [['all','Вся история'],['1','24 часа'],['7','7 дней'],['30','30 дней']], scope);
    const charts = el('div');
    root.append(toolbar('Динамика проверок', period), charts);
    function draw() {
      const points = data.filter(p => scope === 'all' || Date.parse(p.at) >= Date.now() - Number(scope) * 86400000);
      charts.replaceChildren();
      if (!points.length) return charts.append(hint('В этом периоде нет завершённых проверок.'));
      const last = points.length - 1;
      const slider = el('input','an-range');
      slider.type = 'range';
      slider.min = 0;
      slider.max = last;
      slider.value = last;
      slider.disabled = !last;
      slider.setAttribute('aria-label','Выберите точку на графиках');
      const readout = el('output','an-time');
      const updates = [];
      const x = i => last ? 16 + i * 968 / last : 500;
      function plot(name, values, format, max, color) {
        const box = el('div','an-chart');
        const value = el('strong');
        const graphic = svg('svg',{viewBox:'0 0 1000 152', preserveAspectRatio:'none','aria-hidden':'true'});
        for (const y of [12,76,140]) graphic.append(svg('path',{d:'M16 '+y+'H984', class:'an-grid'}));
        const y = i => 140 - 128 * values[i] / max;
        let path = '';
        values.forEach((v,i) => {
          if (v == null) return;
          path += (values[i-1] == null ? 'M' : 'L') + x(i) + ' ' + y(i);
          if (values[i-1] == null && values[i+1] == null) path += 'h1';
        });
        graphic.append(svg('path',{d:path,stroke:color,'stroke-width':3}));
        const cursor = svg('line',{y1:6,y2:146,stroke:'var(--muted)'});
        const marker = svg('line',{stroke:color,'stroke-width':8});
        graphic.append(cursor,marker);
        const scale = el('div','an-scale');
        scale.append(el('span','',format(max)),el('span','',format(0)));
        const frame = el('div','an-frame');
        frame.append(scale,graphic);
        box.append(toolbar(name,value),frame);
        updates.push(i => {
          value.textContent = values[i] == null ? 'Нет данных' : format(values[i]);
          for (const node of [cursor,marker]) {
            node.setAttribute('x1',x(i));
            node.setAttribute('x2',x(i));
          }
          marker.setAttribute('visibility',values[i] == null ? 'hidden' : 'visible');
          marker.setAttribute('y1',y(i));
          marker.setAttribute('y2',y(i)+0.01);
        });
        graphic.onclick = e => {
          const rect = graphic.getBoundingClientRect();
          slider.value = Math.round(((e.clientX-rect.left)/rect.width*1000-16)*last/968);
          update();
        };
        charts.append(box);
      }
      plot('Доля ONLINE',points.map(p => p.total ? 100*p.online/p.total : null),
        v => fmt(Math.round(v*10)/10)+'%',100,'var(--green)');
      const delays = points.map(p => p.latency);
      plot('Средняя задержка', delays, ms,Math.max(100, Math.ceil(Math.max(...delays)/100)*100),'var(--amber)');
      function update() {
        const i = Number(slider.value), p = points[i];
        readout.textContent = (p.daily ? 'За сутки · ' : '') + fullDate(p.at) + ' · ONLINE ' + p.online + ' из ' + p.total + ' · ' + ms(p.latency);
        slider.setAttribute('aria-valuetext',readout.textContent);
        updates.forEach(fn => fn(i));
      }
      slider.oninput = update;
      const bounds = el('div','an-bounds');
      bounds.append(el('span','',fullDate(points[0].at)),el('span','',fullDate(points[last].at)));
      charts.append(bounds,slider,readout,hint('Последовательные точки — завершённые циклы или суточные итоги. Выберите точку на графике или переместите ползунок.'));
      update();
    }
    period.onchange = () => { scope = period.value; draw(); };
    draw();
  }

  // Local Natural Earth 1:110m country boundaries. No IP or location data leaves this page.
  async function map(root, rows) {
    const code = row => row.geo_country || row.country || '';
    const located = row => Number.isFinite(row.latitude) && Number.isFinite(row.longitude);
    const countries = [...new Set(rows.map(code))].sort((a,b) => region(a).localeCompare(region(b),'ru'));
    if (!countries.includes(selectedCountry === '?' ? '' : selectedCountry)) selectedCountry = '';
    const filter = select('Страна подключения',[['','Все страны'], ...countries.map(c => [c || '?',region(c)])],selectedCountry);
    const scroll = el('div','an-map');
    const tooltip = el('div','an-map-tooltip');
    tooltip.id = 'map-connection-tooltip';
    tooltip.setAttribute('role','tooltip');
    tooltip.hidden = true;
    let activePin, hideTimer;
    function hideTooltip() {
      clearTimeout(hideTimer);
      activePin?.removeAttribute('aria-describedby');
      activePin = null;
      tooltip.hidden = true;
    }
    function deferHide() {
      clearTimeout(hideTimer);
      hideTimer = setTimeout(() => {
        if (!tooltip.matches(':hover') && document.activeElement !== activePin) hideTooltip();
      }, 150);
    }
    function showTooltip(pin, country, names) {
      hideTooltip();
      activePin = pin;
      tooltip.replaceChildren(el('strong','',region(country)));
      const connections = el('ul');
      names.forEach(name => connections.append(el('li','',name)));
      tooltip.append(connections);
      tooltip.hidden = false;
      pin.setAttribute('aria-describedby',tooltip.id);
      positionTooltip(pin);
    }
    function positionTooltip(pin) {
      const box = pin.getBoundingClientRect();
      const frame = scroll.getBoundingClientRect();
      const left = Math.max(8, Math.min(box.left - frame.left + box.width / 2 - tooltip.offsetWidth / 2,
        scroll.clientWidth - tooltip.offsetWidth - 8));
      const below = box.bottom - frame.top + 8;
      const top = below + tooltip.offsetHeight <= scroll.clientHeight - 8 ? below :
        Math.max(8, box.top - frame.top - tooltip.offsetHeight - 8);
      tooltip.style.left = (scroll.scrollLeft + left) + 'px';
      tooltip.style.top = (scroll.scrollTop + top) + 'px';
    }
    tooltip.onpointerenter = () => clearTimeout(hideTimer);
    tooltip.onpointerleave = deferHide;
    scroll.onscroll = () => { if (activePin) positionTooltip(activePin); };
    dismissMapTooltip = hideTooltip;
    const list = el('div','an-list');
    const zoom = select('Масштаб карты',[['1','100%'],['2','200%'],['4','400%']],'1');
    root.append(toolbar('Карта подключений',filter,zoom),scroll,
      el('div','an-map-legend'),list);
    root.querySelector('.an-map-legend').append(
      el('span','an-legend-exact','По выходному IP'),
      el('span','an-legend-country','Ориентир по стране'),
      el('small','','Natural Earth'));
    countryInsights(root, snapshot?.insights);
    const graph = svg('svg',{viewBox:'0 0 1440 720',class:'an-world',role:'group','aria-label':'Отметки подключений на карте'});
    const pins = svg('g',{});
    const positions = new Map();
    function draw() {
      hideTooltip();
      const key = filter.value;
      selectedCountry = key;
      const shown = rows.filter(row => !key || (code(row)||'?') === key);
      list.replaceChildren();
      pins.replaceChildren();
      const clusters = new Map();
      for (const row of shown) {
        const exact = located(row);
        const point = exact ? [(180+row.longitude)*4,(90-row.latitude)*4] : positions.get(code(row));
        if (point) {
          const id = code(row)+'/'+point;
          if (!clusters.has(id)) clusters.set(id,{point,exact,country:code(row),names:[]});
          clusters.get(id).names.push(row.name);
        }
        const item = el('div','an-item');
        item.append(open(row),el('span','an-meta',[region(code(row)), exact ? 'По IP' : point ? 'По стране' : 'Без координат',
          row.asn, row.asn_org].filter(Boolean).join(' · ')), badge(row.status));
        list.append(item);
      }
      const radius = Math.max(5, 1440 * 13 / Math.max(280,scroll.clientWidth) / Number(zoom.value));
      for (const {point:[x,y],exact,country,names} of clusters.values()) {
        const g = svg('g',{class:'an-pin',transform:'translate('+x+' '+y+')',tabindex:'0',role:'button',
          'aria-label':region(country)+' · '+names.join(', ')});
        g.append(svg('circle',{r:radius,fill:exact?'var(--accent)':'#29241d',stroke:'var(--accent)'}));
        g.append(svg('text',{y:radius*.34,'font-size':radius,'text-anchor':'middle',stroke:'none',fill:exact?'var(--bg)':'var(--accent)'},names.length));
        g.onpointerenter = () => showTooltip(g,country,names);
        g.onpointerleave = () => { if (document.activeElement !== g) deferHide(); };
        g.onfocus = () => showTooltip(g,country,names);
        g.onblur = deferHide;
        g.onkeydown = event => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            g.onclick();
            filter.focus();
          }
        };
        g.onclick = () => {filter.value = key ? '' : country || '?'; draw();};
        pins.append(g);
      }
    }
    filter.onchange = draw;
    zoom.onchange = () => {
      graph.setAttribute('width', Number(zoom.value)*100+'%');
      draw();
    };
    draw();
    scroll.append(hint('Загружаем карту…'));
    try {
      if (!world) world = await fetch('/world.json').then(r => r.json());
      if (!scroll.isConnected) return;
      for (const [country,x,y,d] of world) {
        positions.set(country,[x,y]);
        graph.append(svg('path',{d,class:countries.includes(country)?'an-land active':'an-land'}));
      }
      graph.prepend(svg('path',{class:'an-graticule',d:[
        ...Array.from({length:11},(_,i) => 'M'+(120*(i+1))+' 0v720'),
        ...Array.from({length:5},(_,i) => 'M0 '+(120*(i+1))+'h1440'),
      ].join(' '),'aria-hidden':'true'}));
      graph.append(pins);
      scroll.replaceChildren(graph,tooltip);
      graph.setAttribute('width','100%');
      draw();
    } catch {
      scroll.replaceChildren(hint('Карта недоступна. Ниже показан список подключений.'));
    }
  }

  function countryInsights(root, insights) {
    const data = insights || {};
    const countries = data.by_country || {};
    const services = Array.isArray(data.services) ? data.services : [];
    const outages = Array.isArray(data.provider_outages) ? data.provider_outages : [];
    const panel = el('section','an-insights');
    const filter = select('Сервис для сравнения',[['','Выберите сервис'], ...services.map(s=>[s,s])],'');
    const countriesBox = el('div','an-insight-countries');
    const problems = el('div','an-insight-problems');
    panel.append(toolbar('Сравнение стран',filter),countriesBox,el('h3','','Массовые проблемы AS'),problems);
    if (Number(data.excluded_routed) > 0) panel.append(hint(`Пропущено подключений с локальной маршрутизацией: ${Number(data.excluded_routed)}.`));
    root.append(panel);
    function draw() {
      countriesBox.replaceChildren(); problems.replaceChildren();
      if (!filter.value) countriesBox.append(hint('Выберите сервис, чтобы сравнить долю успешных проверок по странам.'));
      else {
        const rows = Object.entries(countries).map(([country,byService]) => {
          const x = byService?.[filter.value] || {};
          const checked = Number(x.checked)||0, ok = Number(x.ok)||0;
          return {country,checked,ok,share:checked ? ok/checked*100 : null};
        }).filter(x=>x.checked).sort((a,b)=>b.share-a.share);
        if (!rows.length) countriesBox.append(hint('Нет данных по странам для этого сервиса.'));
        for (const x of rows) { const row=el('div','an-insight-row'); row.append(el('span','',region(x.country)),el('span','an-insight-value',fmt(Math.round(x.share))+'% · '+x.ok+'/'+x.checked)); countriesBox.append(row); }
      }
      const found=outages;
      if (!found.length) problems.append(hint(data.provider_coverage ? 'Массовых проблем не обнаружено.' : 'Недостаточно данных по провайдерам'));
      for (const x of found) problems.append(el('div','an-insight-row',`${String(x.asn).startsWith('AS') ? x.asn : 'AS'+x.asn} · ${x.provider || 'Провайдер неизвестен'} · ${x.service} · ${x.failed}/${x.checked} · точек: ${x.endpoint_count}`));
    }
    filter.onchange=draw; draw();
  }

  return view => {
    if (!['map','history','matrix'].includes(view)) return;
    const root = $(view+'-view');
    if (!root) return;
    root.classList.add('an-root');
    root.replaceChildren();
    const rows = snapshot?.cycle?.results || [];
    if (view === 'history') history(root, snapshot?.history || []);
    else if (!rows.length) root.append(hint('Нет подключений для отображения. Дождитесь завершения проверки.'));
    else if (view === 'matrix') matrix(root,rows);
    else map(root,rows);
  };
})();
