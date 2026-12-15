(() => {
  const byId = id => document.getElementById(id);
  const {events, links, focus} = JSON.parse(byId('lane-data').textContent);
  const lanes = [...new Set(events.map(e => e.source))];
  const chart = byId('chart'), info = byId('inspection');
  let selected = focus || events[0].event_id, grouped = false;
  function draw(scroll = false) {
    const step = Number(byId('zoom').value);
    const groups = new Map(), locations = new Map();
    for (const event of events) {
      const key = grouped ? event.source + ' ' + event.timestamp_utc.slice(0,13) : event.event_id;
      if (!groups.has(key)) groups.set(key, {x:145 + groups.size*step, y:48 + lanes.indexOf(event.source)*76, items:[]});
      const group = groups.get(key);
      group.items.push(event);
      locations.set('e'+event.event_id,group);
    }
    const width = 175 + groups.size*step;
    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('width',width);
    svg.setAttribute('height',lanes.length*76 + 25);
    function shape(tag, attrs, text = '') {
      const el = document.createElementNS(svg.namespaceURI,tag);
      for (const [key,value] of Object.entries(attrs)) el.setAttribute(key,value);
      el.textContent = text;
      svg.appendChild(el);
      return el;
    }
    lanes.forEach((lane,i) => {
      const y = 48+i*76;
      shape('line',{x1:110,x2:width,y1:y,y2:y,stroke:'#cbd5e1'});
      shape('text',{x:6,y:y+5,fill:'#334155'},lane);
    });
    const chosen = locations.get('e'+selected);
    info.replaceChildren();
    const title = document.createElement('h3');
    title.textContent = chosen.items.length>1 ? chosen.items.length+' events in this group' :
      '#'+selected+' · '+chosen.items[0].description;
    info.appendChild(title);
    for (const edge of links) {
      const a = locations.get(edge.from), b = locations.get(edge.to);
      const active = a===chosen || b===chosen;
      shape('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:active?'#0f766e':'#cbd5e1',
        'stroke-width':active?3:1,'stroke-dasharray':edge.category==='temporal_association'?'4 4':'none'});
      if (active) {
        const p = document.createElement('p');
        p.textContent = edge.from+' → '+edge.to+' · '+edge.details.reason;
        info.appendChild(p);
      }
    }
    for (const group of groups.values()) {
      const {x,y,items} = group;
      const first = items[0];
      const label = grouped ? first.timestamp_utc.slice(5,13).replace('T',' ')+'h · '+items.length : '#'+first.event_id;
      const circle = shape('circle',{cx:x,cy:y,r:group===chosen?10:7,role:'button',tabindex:0,
        'aria-label':label,fill:items.some(e=>e.timezone_assumed)?'#c65c13':'#0f766e',
        stroke:group===chosen?'#142a4b':'white','stroke-width':3,cursor:'pointer'});
      if (step>=60 || group===chosen) shape('text',{x,y:y+26,'text-anchor':'middle','font-size':11},label);
      const choose = () => {
        if (group!==chosen) selected = first.event_id;
        grouped = false;
        draw(true);
      };
      circle.onclick = choose;
      circle.onkeydown = e => { if (e.key==='Enter' || e.key===' ') {e.preventDefault(); choose();} };
    }
    chart.replaceChildren(svg);
    if (scroll) chart.scrollLeft = chosen.x - chart.clientWidth/2;
    byId('group').textContent = grouped ? 'Expand events' : 'Group by source and UTC hour';
    for (const e of events) byId('row-'+e.event_id).style.backgroundColor =
      locations.get('e'+e.event_id)===chosen ? '#ccfbf1' : '';
  }
  byId('group').onclick = () => {grouped = !grouped; draw(true);};
  byId('zoom').oninput = () => draw(true);
  document.querySelectorAll('[data-event]').forEach(b => b.onclick = () => {
    selected=Number(b.dataset.event); grouped=false; draw(true); chart.scrollIntoView({block:'center'});
  });
  draw(true);
})();
