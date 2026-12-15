// Attack Map page - fills page.html with data from routes.py (shared helpers are in src/shared/shared.js)
// ─── ATTACK MAP ────────────────────────────────────────────────
const MAP = {ready:false, k:1, data:[], countryOf:{}};
const MAP_R = {high:5, medium:4, low:3};
// approximate location of each AWS region (the EC2 server)
const REGION_LL = {'ap-southeast-1':[103.82,1.35,'Singapore'], 'ap-southeast-2':[151.21,-33.87,'Sydney'], 'ap-southeast-3':[106.85,-6.21,'Jakarta'], 'ap-southeast-5':[101.69,3.14,'Kuala Lumpur'],
  'ap-northeast-1':[139.69,35.69,'Tokyo'], 'ap-northeast-2':[126.98,37.57,'Seoul'], 'ap-south-1':[72.88,19.08,'Mumbai'],
  'us-east-1':[-77.49,39.04,'N. Virginia'], 'us-east-2':[-82.99,39.96,'Ohio'], 'us-west-1':[-122.42,37.77,'N. California'], 'us-west-2':[-122.68,45.52,'Oregon'],
  'eu-west-1':[-6.26,53.35,'Ireland'], 'eu-west-2':[-0.13,51.51,'London'], 'eu-central-1':[8.68,50.11,'Frankfurt'], 'ca-central-1':[-73.57,45.50,'Montreal'],
  'sa-east-1':[-46.63,-23.55,'São Paulo']};

async function initMap() {
  if (MAP.ready || MAP.loading) return; MAP.loading = true;
  const box = $('attack-map');
  if (!window.d3 || !window.topojson) { $('map-msg').textContent = 'Map libraries failed to load (offline?) — see the table below'; MAP.loading = false; return; }
  try {
    const world = await d3.json('https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json');
    const W = 960, H = 460;
    const svg = d3.select(box).insert('svg', '.map-msg').attr('viewBox', `0 0 ${W} ${H}`).attr('preserveAspectRatio', 'xMidYMid meet');
    const countries = topojson.feature(world, world.objects.countries);
    countries.features = countries.features.filter(f => f.properties.name !== 'Antarctica');
    MAP.features = countries.features;
    MAP.proj = d3.geoNaturalEarth1().fitSize([W, H], countries);
    MAP.path = d3.geoPath(MAP.proj);
    MAP.g = svg.append('g');
    MAP.g.append('path').attr('class', 'map-grid').attr('d', MAP.path(d3.geoGraticule10()));
    MAP.g.append('g').selectAll('path').data(MAP.features).join('path').attr('class', 'map-country').attr('d', MAP.path);
    MAP.heat = MAP.g.append('g'); MAP.arcs = MAP.g.append('g'); MAP.srv = MAP.g.append('g'); MAP.dots = MAP.g.append('g');
    const M = 60;   // a little slack so the map can be panned a bit even at default zoom
    MAP.zoom = d3.zoom().scaleExtent([1, 8]).translateExtent([[-M, -M], [W + M, H + M]])
      .on('zoom', e => { MAP.g.attr('transform', e.transform); MAP.k = e.transform.k; scaleMapMarks(); });
    svg.call(MAP.zoom).on('dblclick.zoom', null);
    svg.on('click', () => { collapseSpider(); closeMapPop(); });   // click empty space: fold clusters + close pop-up
    MAP.svg = svg;
    $('map-reset').onclick = () => { collapseSpider(); svg.transition().duration(400).call(MAP.zoom.transform, d3.zoomIdentity); };
    $('map-zoom-in').onclick = () => svg.transition().duration(250).call(MAP.zoom.scaleBy, 1.6);
    $('map-zoom-out').onclick = () => svg.transition().duration(250).call(MAP.zoom.scaleBy, 1 / 1.6);
    MAP.ready = true; $('map-msg').textContent = '';
  } catch (e) { $('map-msg').textContent = 'Could not load the world map (offline?) — see the table below'; }
  MAP.loading = false;
}

async function loadMap() {
  const [, data] = await Promise.all([MAP.init || (MAP.init = initMap()), api('/api/geo?range=' + (S.monRange || 'all'))]);   // outline and IPs (same today/.../all filter as the page) in parallel
  if (!MAP.ready) MAP.init = null;   // outline failed (e.g. offline): try again next time
  MAP.data = data;
  renderMap();
}

function setMapRiskFilter(level, toggle = false) {
  if (!['all', 'high', 'medium', 'low'].includes(level)) return;
  S.mapFilter = toggle && S.mapFilter === level ? 'all' : level;
  store.set('mapFilter', S.mapFilter);
  closeMapPop(); MAP.expand = null;
  renderMap();
}
document.querySelectorAll('#map-filter button').forEach(b => b.onclick = () => setMapRiskFilter(b.dataset.v));
document.querySelectorAll('.map-legend [data-map-risk]').forEach(b => {
  b.onclick = () => setMapRiskFilter(b.dataset.mapRisk, true);
});
S.mapFilter = store.get('mapFilter', 'all');

function setMapFeedExpanded(open) {
  S.mapFeedOpen = !!open;
  $('map-feed').classList.toggle('expanded', S.mapFeedOpen);
  $('map-feed-list').hidden = !S.mapFeedOpen;
  $('map-feed-toggle').textContent = S.mapFeedOpen ? 'Hide' : 'Show';
  $('map-feed-toggle').setAttribute('aria-expanded', String(S.mapFeedOpen));
}
$('map-feed-toggle').onclick = () => setMapFeedExpanded(!S.mapFeedOpen);

function countryOf(d) {           // which world-map country the point is in (cached per IP)
  if (!(d.ip in MAP.countryOf)) MAP.countryOf[d.ip] = MAP.features.find(f => d3.geoContains(f, [d.lon, d.lat])) || null;
  return MAP.countryOf[d.ip];
}

function renderMap() {
  const f = S.mapFilter || 'all';
  document.querySelectorAll('#map-filter button').forEach(b => b.classList.toggle('on', b.dataset.v === f));
  document.querySelectorAll('.map-legend [data-map-risk]').forEach(b => {
    b.classList.toggle('on', b.dataset.mapRisk === f);
    b.setAttribute('aria-pressed', String(b.dataset.mapRisk === f));
  });
  const all = MAP.data || [];
  for (const lvl of ['high', 'medium', 'low']) $('mf-' + lvl).textContent = all.filter(g => g.risk_level === lvl).length;
  $('mf-all').textContent = all.length;
  const vis = all.filter(g => f === 'all' || g.risk_level === f);
  const pts = vis.filter(g => g.country_code !== 'LO' && (g.lat || g.lon));

  // stats + top countries (by country name from the geolocation)
  const byCountry = {};
  for (const g of pts) {
    const c = byCountry[g.country] || (byCountry[g.country] = {name: g.country, flag: g.flag, n: 0, worst: 'low'});
    c.n++; if (RISK_ORDER[g.risk_level] < RISK_ORDER[c.worst]) c.worst = g.risk_level;
  }
  const ranked = Object.values(byCountry).sort((a, b) => b.n - a.n);
  const maxN = ranked[0] ? ranked[0].n : 1;
  if ($('map-countries')) $('map-countries').innerHTML = ranked.slice(0, 8).map(c => `<div class="c-row"><span>${esc(c.flag)}</span><span>${esc(c.name)}</span><span class="n">${c.n}</span>
    <div class="bar"><div style="width:${c.n / maxN * 100}%;background:${COLORS[c.worst]}"></div></div></div>`).join('') || '<div class="empty">No public attacker IPs</div>';

  if (!MAP.ready) return;
  $('map-msg').textContent = pts.length ? '' : (all.length ? 'No public IPs for this filter' : 'No public source IPs yet');

  // your server
  const region = S.system && S.system.aws_region;
  const srv = REGION_LL[region] || null;
  MAP.srvXY = srv ? MAP.proj([srv[0], srv[1]]) : null;
  MAP.srv.selectAll('g.map-srv').data(srv ? [srv] : []).join(enter => {
    const g = enter.append('g').attr('class', 'map-srv');
    g.append('circle').attr('class', 'r').attr('r', 9);
    g.append('circle').attr('class', 'r r2').attr('r', 9);   // second ring, half a beat later = radar ping
    g.append('circle').attr('class', 'c').attr('r', 5);
    g.append('text').attr('x', 9).attr('y', 4);
    return g;
  }).select('text').text(d => `Your server · ${d[2]}`);

  // country heat (attacker IPs per country)
  const heat = new Map();
  for (const g of pts) { const c = countryOf(g); if (c) heat.set(c, (heat.get(c) || 0) + 1); }
  const hmax = Math.max(1, ...heat.values());
  MAP.heat.selectAll('path').data([...heat.entries()], d => d[0].id).join('path').attr('class', 'map-heat')
    .attr('d', d => MAP.path(d[0])).style('fill-opacity', d => 0.07 + 0.22 * d[1] / hmax);

  // attack paths: a faint curve from each attacker to the server, with a bright "shot" travelling along it.
  // High risk fires fastest; each IP starts at its own point so the shots don't move in step.
  const arcD = d => {
    const [x1, y1] = MAP.proj([d.lon, d.lat]), [x2, y2] = MAP.srvXY;
    const dist = Math.hypot(x2 - x1, y2 - y1);
    return `M${x1},${y1} Q${(x1 + x2) / 2},${(y1 + y2) / 2 - dist * 0.3} ${x2},${y2}`;
  };
  const SPEED = {high: 1.8, medium: 2.8, low: 4};
  const seed = ip => [...ip].reduce((n, c) => (n * 31 + c.charCodeAt(0)) % 997, 7);
  // arcs = attack paths: default (All) shows only High (red) so the map stays tidy; picking a level (incl. Low) shows that level's arcs. Capped at the 6 newest so the shots don't pile up.
  // All → arcs for every level (all colours); a specific filter → that level's arcs. Capped at the 15 newest so it stays bounded.
  const arcPts = MAP.srvXY ? pts.filter(d => f === 'all' || d.risk_level === f).sort((a, b) => (b.last_ts || 0) - (a.last_ts || 0)).slice(0, 15) : [];
  MAP.arcs.selectAll('g.map-arcg').data(arcPts, d => d.ip).join(enter => {   // coloured by risk (follows the High / Medium filter)
    const g = enter.append('g').attr('class', 'map-arcg');
    g.append('path').attr('class', 'map-arc');
    g.append('path').attr('class', 'map-shot').attr('pathLength', 100);
    return g;
  }).each(function (d) {
    const g = d3.select(this), c = COLORS[d.risk_level], t = SPEED[d.risk_level] || 3;
    g.selectAll('path').attr('d', arcD(d));
    g.select('.map-arc').style('stroke', c);
    g.select('.map-shot').style('stroke', c).style('color', c)
      .style('animation-duration', t + 's').style('animation-delay', -(seed(d.ip) % 100) / 100 * t + 's');
  });

  // Latest five geolocated IPs follow the selected risk filter.
  const feed = pts.filter(g => g.last_ts).sort((a, b) => b.last_ts - a.last_ts).slice(0, 5);
  $('map-feed').hidden = !feed.length;
  setMapFeedExpanded(S.mapFeedOpen);
  $('map-feed-list').innerHTML = feed.map(g => `<button type="button" class="map-feed-row" data-ip="${esc(g.ip)}">
      <span class="dot ${esc(g.risk_level)}"></span><span class="ip">${esc(g.ip)}</span>
      <span class="cc">${esc(g.country_code || '')}</span><span class="t">${esc(new Date(g.last_ts * 1000).toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit', second: '2-digit'}))}</span></button>`).join('');

  // attacker dots — IPs that land on the same spot (same city) are grouped so they can fan out on click
  const grp = new Map();
  for (const d of pts) { const [x, y] = MAP.proj([d.lon, d.lat]); const key = `${Math.round(x)},${Math.round(y)}`;
    (grp.get(key) || grp.set(key, []).get(key)).push(d); }
  for (const arr of grp.values()) arr.forEach((d, i) => { d._grp = arr.length > 1 ? arr[0].ip : null; d._gn = arr.length; d._gi = i; });
  if (MAP.expand && !pts.some(d => d._grp === MAP.expand)) MAP.expand = null;   // expanded cluster gone after re-render

  const tip = $('map-tip');
  const sel = MAP.dots.selectAll('g.map-dot').data(pts, d => d.ip).join(enter => {
    const g = enter.append('g').attr('class', 'map-dot');
    g.append('line').attr('class', 'spoke');                    // leader line, shown when a cluster is fanned out
    g.append('circle').attr('class', 'map-ring');
    g.append('circle').attr('class', 'core');
    g.append('circle').attr('class', 'hit').attr('r', 12);      // larger invisible target = easy to click
    g.append('text').attr('class', 'count').attr('dy', '0.32em');
    return g;
  });
  sel.select('.core').style('fill', d => COLORS[d.risk_level]).style('color', d => COLORS[d.risk_level]).style('stroke', 'var(--map-bg)').style('stroke-width', 1);
  sel.select('.map-ring').style('stroke', d => COLORS[d.risk_level]).style('display', d => d.risk_level === 'low' ? 'none' : null);
  sel.on('mousemove', (ev, d) => {
    const b = $('attack-map').getBoundingClientRect();
    tip.style.display = 'block'; tip.style.left = (ev.clientX - b.left + 12) + 'px'; tip.style.top = (ev.clientY - b.top + 12) + 'px';
    tip.innerHTML = (d._gn > 1 && MAP.expand !== d._grp)
      ? `<b>${d._gn} IPs here</b><br><span class="muted">Click to fan them out</span>`
      : `<b>${esc(d.ip)}</b> ${badge(d.risk_level)}<br>${esc(d.flag)} ${esc(d.city)}, ${esc(d.country)}<br><span class="muted">Click for details</span>`;
  }).on('mouseleave', () => { tip.style.display = 'none'; })
    .on('click', (ev, d) => { ev.stopPropagation(); tip.style.display = 'none';
      if (d._gn > 1 && MAP.expand !== d._grp) { MAP.expand = d._grp; scaleMapMarks(); return; }   // first click fans the stack out
      showMapPop(d.ip); });
  if (MAP.selIp && !vis.some(g => g.ip === MAP.selIp)) closeMapPop(); else if (MAP.selIp) showMapPop(MAP.selIp);
  scaleMapMarks();
}

function showMapPop(ip) {
  const d = (MAP.data || []).find(g => g.ip === ip); if (!d) return closeMapPop();
  MAP.selIp = ip;
  d3.selectAll('#attack-map .map-dot').classed('sel', g => g && g.ip === ip);
  const status = d.whitelisted ? 'Whitelisted' : d.blocked ? 'Blocked' : d.redirected ? 'In honeypot' : d.risk_level === 'low' ? 'Normal' : 'Monitoring';
  const pop = $('map-pop');
  pop.innerHTML = `<div class="map-pop-head"><b>${esc(d.ip)}</b>${badge(d.risk_level)}<button class="map-pop-x pd-x" title="Close" aria-label="Close"><svg class="ic"><use href="#i-x"/></svg></button></div>
    <dl><dt>Location</dt><dd>${esc(d.flag)} ${esc(d.city)}, ${esc(d.country)}</dd>
    <dt>ISP</dt><dd>${esc(d.isp)}</dd>
    <dt>Flows</dt><dd>${d.flow_count}</dd>
    <dt>Confidence</dt><dd>${pct(d.confidence)}</dd>
    <dt>Status</dt><dd>${status}</dd></dl>
    <div class="map-pop-acts">
      <button class="btn btn-ghost btn-sm" data-a="profile">Attack story</button>
      <button class="btn btn-ghost btn-sm" data-a="xai">Why flagged?</button>
      ${d.blocked ? '<button class="btn btn-ghost btn-sm" data-a="unblock">Unblock</button>' : '<button class="btn btn-danger btn-sm" data-a="block">Block</button>'}
      ${d.whitelisted ? '<button class="btn btn-ghost btn-sm" data-a="unwhitelist">Un-whitelist</button>' : '<button class="btn btn-ghost btn-sm" data-a="whitelist">Whitelist</button>'}
    </div>`;
  pop.classList.add('show');
  pop.querySelector('.map-pop-x').onclick = closeMapPop;
  pop.querySelectorAll('[data-a]').forEach(b => b.onclick = async () => {
    if (b.dataset.a === 'xai') return openXai(ip);
    if (b.dataset.a === 'profile') return openProfile(ip);
    await ipAction(b.dataset.a, ip); loadMap();
  });
}
function closeMapPop() {
  MAP.selIp = null; $('map-pop').classList.remove('show');
  if (window.d3) d3.selectAll('#attack-map .map-dot').classed('sel', false);
}
$('map-pop').addEventListener('mousedown', e => e.stopPropagation());
$('map-feed').addEventListener('mousedown', e => e.stopPropagation());
$('map-feed').addEventListener('click', e => { const r = e.target.closest('.map-feed-row'); if (r) showMapPop(r.dataset.ip); });
$('map-pop').addEventListener('wheel', e => e.stopPropagation());

// spiderfy: where a dot sits once its cluster is fanned out (screen px around the true spot; [0,0] when folded)
function spoke(d) {
  if (!d || d._gn < 2 || MAP.expand !== d._grp) return [0, 0];
  const R = 14 + 2.2 * d._gn, a = 2 * Math.PI * d._gi / d._gn - Math.PI / 2;
  return [R * Math.cos(a), R * Math.sin(a)];
}
function collapseSpider() { if (MAP.expand) { MAP.expand = null; scaleMapMarks(); } }

// keep dots and labels the same size on screen while zoomed; apply spiderfy offsets + cluster badges
function scaleMapMarks() {
  if (!MAP.ready) return;
  const k = MAP.k || 1;
  MAP.dots.selectAll('g.map-dot')
    .attr('transform', d => { const [x, y] = MAP.proj([d.lon, d.lat]); const [ox, oy] = spoke(d); return `translate(${x},${y}) scale(${1 / k}) translate(${ox},${oy})`; })
    .classed('stacked', d => d._gn > 1 && MAP.expand !== d._grp);
  MAP.dots.selectAll('.core').attr('r', d => MAP_R[d.risk_level]);
  MAP.dots.selectAll('.map-ring').attr('r', d => MAP_R[d.risk_level] + 2);
  MAP.dots.selectAll('.spoke').each(function (d) { const [ox, oy] = spoke(d); d3.select(this).attr('x1', -ox).attr('y1', -oy).attr('x2', 0).attr('y2', 0).style('display', ox || oy ? null : 'none'); });
  MAP.dots.selectAll('.count').text('');   // cluster IP-count badge hidden (user: don't show how many IPs are stacked); stacks still fan out on click
  MAP.srv.selectAll('g.map-srv').attr('transform', () => MAP.srvXY ? `translate(${MAP.srvXY[0]},${MAP.srvXY[1]}) scale(${1 / k})` : null);
}

// (no own page any more: Live Monitor's loader calls loadMap)
