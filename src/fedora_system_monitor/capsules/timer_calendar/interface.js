"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const {now, stop, rows, notes} = JSON.parse($("model").textContent);
  const root = $("body");
  const names = {user:"Utente", system:"Sistema"};
  const kinds = {calendar:"Orario fisso", variable:"Finestra variabile", mixed:"Calendario e avvio",
    relative:"Dall’avvio", after:"Dalla fine", once:"Una volta", unknown:"Non prevedibile", inactive:"Non attivo"};
  const modes = {manager:"Prossimo scatto", calendar:"Calendario", estimate:"Stima relativa"};
  const states = {disabled:"Disabilitato", masked:"Mascherato", alias:"Alias", static:"Statico",
    transient:"Temporaneo", enabled:"Abilitato", "masked-runtime":"Mascherato nella sessione"};
  const relative = {OnUnitActive:"Dall’avvio del servizio", OnUnitInactive:"Dalla fine del servizio",
    OnBoot:"Dall’avvio del PC", OnStartup:"Dall’avvio del gestore", OnActive:"Dall’attivazione del timer"};
  const active = rows.filter(r => r.state === "active");
  const value = n => new Intl.NumberFormat("it-IT", {maximumFractionDigits:2}).format(n);
  const it = ts => new Date(Math.round(ts * 1000));
  const pad = n => String(n).padStart(2, "0");
  const hour = ts => {
    const d = it(ts);
    return [d.getHours(),d.getMinutes(),d.getSeconds()].map(pad).join(":");
  };
  const date = ts => it(ts).toLocaleDateString("it-IT",{day:"2-digit",month:"short"});
  const stamp = ts => ts == null ? "Non disponibile" : date(ts) + " · " + hour(ts);
  const shortName = r => r.name.replace(/\.timer$/, "");
  const label = r => names[r.scope] + " · " + shortName(r);
  const seconds = t => t == null ? "n.d." : t === 0 ? "0 s" : t < 1 ? value(t * 1000) + " ms" :
    t < 60 ? value(t) + " s" : t < 3600 ? value(t / 60) + " min" : value(t / 3600) + " h";
  const duration = r => r.history?.p50 ?? r.lastDuration;
  const longer = r => r.history?.p95 ?? r.lastDuration;
  const kindText = r => r.kind === "inactive" ? (states[r.file] || r.file) : kinds[r.kind];
  const el = (name, text, cls) => {
    const e = document.createElement(name);
    if (text != null) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  };
  function button(text, fn, cls) {
    const b = el("button", text, cls);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
  }
  function selectOption(id, text, key) { $(id).add(new Option(text, key)); }
  function entry(name, note) {
    const a = el("div", name);
    if (note) a.append(el("small", note));
    return a;
  }
  function table(columns, data, wrap = false) {
    const t = el("table");
    const header = t.createTHead().insertRow();
    for (const title of columns) {
      const col = el("th", title);
      col.scope = "col";
      header.append(col);
    }
    const body = t.createTBody();
    for (const values of data) {
      const row = body.insertRow();
      values.forEach((v,i) => {
        const td = row.insertCell();
        td.dataset.label = columns[i];
        td.append(v);
      });
    }
    if (!wrap) return t;
    const div = el("div", null, "scroll");
    div.append(t);
    return div;
  }
  function pages(target, total, page, size, render) {
    target.className = "bar paging";
    target.replaceChildren();
    if (total <= size) return;
    const nav = el("nav");
    const previous = button("Precedenti", () => render(page - 1));
    previous.disabled = page === 0;
    const next = button("Successivi", () => render(page + 1));
    next.disabled = (page + 1) * size >= total;
    nav.append(previous, next);
    const range = (page * size + 1) + "–" + Math.min(total,(page + 1) * size) + " di " + value(total);
    target.append(el("span", range), nav);
  }

  // The host stores runs of equally spaced dates. Only expand the range in use.
  function* events(r, from=now, until=stop, estimates=true) {
    for (const part of r.spans) {
      if (!estimates && part.mode === "estimate") continue;
      const i0 = part.step ? Math.max(0, Math.ceil((from - part.first) / part.step)) : 0;
      for (let i=i0; i<part.count; i++) {
        const t = part.first + part.step * i;
        if (t >= until) break;
        if (t < from && part.mode !== "manager") continue;
        let low=t, high=t + (r.accuracy || 0);
        if (part.mode === "calendar") high += r.delay || 0;
        if (part.mode === "estimate") {
          low = part.origin + part.early * (i+1);
          high = part.origin + (r.accuracy || 0) + part.late * (i+1);
        }
        yield {t,low,high,mode:part.mode,drift:part.mode === "estimate" && high-low >= part.step};
      }
    }
  }

  // Build real, local hour bins. A repeated hour is merged and a skipped one is left blank.
  const days = new Map(), bins = [];
  const dayKey = ts => {
    const d = it(ts);
    return [d.getFullYear(),pad(d.getMonth()+1),pad(d.getDate())].join("-");
  };
  for (let t=now; t<stop;) {
    const key = dayKey(t);
    if (!days.has(key)) days.set(key,{start:t,slots:[]});
    const day = days.get(key), local = it(t), h = local.getHours();
    const end = Math.min(stop,t+3600-local.getMinutes()*60-local.getSeconds());
    let bin = day.slots[h];
    if (!bin) {
      bin = {from:t, until:end, key, h};
      day.slots[h]=bin;
      bins.push(bin);
    }
    bin.until=end;
    t=end;
  }

  const narrow=window.matchMedia("(max-width:690px)");
  let selected=null, cursor=bins[0];
  const group=h=>h<12?"morning":"evening";
  function focusCell(bin,move=false) {
    if (!bin) return;
    if (cursor.element) cursor.element.tabIndex=-1;
    cursor=bin;
    bin.element.tabIndex=0;
    if (move) bin.element.focus();
  }
  function half(late) {
    $("grid").classList.toggle("pm",late);
    $("am").setAttribute("aria-pressed",String(!late));
    $("pm").setAttribute("aria-pressed",String(late));
    if (narrow.matches && (cursor.h>=12)!==late) {
      focusCell(bins.find(b=>(b.h>=12)===late));
    }
  }
  function moveCell(event,b) {
    const shifts={ArrowRight:1,ArrowLeft:-1,ArrowUp:-24,ArrowDown:24};
    if (!(event.key in shifts)) return;
    event.preventDefault();
    const next=bins[bins.indexOf(b)+shifts[event.key]];
    if (next) {
      half(next.h>=12);
      focusCell(next,true);
    }
  }
  function paint() {
    const estimates=$("estimates").checked;
    bins.forEach(b => {b.load=0; b.starts=0; b.units=new Map();});
    for (const r of active) {
      let i=0;
      for (const e of events(r,now,stop,estimates)) {
        while (i<bins.length && bins[i].until<=e.t) i++;
        if (i>=bins.length) break;
        const b=bins[i];
        if (e.t>=b.from || e.high>=b.from) {
          b.starts++;
          if (!b.units.has(r)) b.units.set(r,{first:e,n:0});
          b.units.get(r).n++;
        }
        const end=e.t+(duration(r)||0);
        for (let j=i; j<bins.length && bins[j].from<end; j++) {
          const k=bins[j];
          k.load+=Math.max(0,Math.min(end,k.until)-Math.max(e.t,k.from));
        }
      }
    }
    const sorted=bins.map(b=>b.load/(b.until-b.from)).sort((a,b)=>a-b);
    const grid=$("grid");
    grid.replaceChildren(el("span"));
    for (let i=0;i<24;i++) grid.append(el("span",pad(i),group(i)));
    function info(b) {
      return date(b.from)+" "+pad(b.h)+" h · "+value(b.starts)+" avvii · "+seconds(b.load)+" di lavoro";
    }
    for (const day of days.values()) {
      grid.append(el("span",date(day.start),"day"));
      for (let h=0;h<24;h++) {
        const b=day.slots[h];
        if (!b) {grid.append(el("span",null,"slot blank "+group(h))); continue;}
        const n=sorted.findIndex(x=>x>=b.load/(b.until-b.from));
        const level=1+Math.min(4,Math.floor(5*n/sorted.length));
        const cell=button("",()=>selectHour(selected===b ? null : b),"slot c"+level+" "+group(h));
        cell.tabIndex=cursor===b?0:-1;
        cell.onkeydown=event=>moveCell(event,b);
        cell.setAttribute("aria-label",info(b));
        cell.setAttribute("aria-pressed",String(selected===b));
        cell.title=info(b);
        const show=()=>{$("cell-info").textContent=info(b);};
        const restore=()=>{$("cell-info").textContent=selected ? info(selected) : "";};
        cell.onfocus=()=>{focusCell(b);show();}; cell.onmouseenter=show; cell.onblur=restore; cell.onmouseleave=restore;
        b.element=cell;
        grid.append(cell);
      }
    }
    $("cell-info").textContent=selected ? info(selected) : "";
  }

  function selectHour(bin) {
    if (selected) selected.element.setAttribute("aria-pressed","false");
    selected=bin;
    if (bin) {
      bin.element.setAttribute("aria-pressed","true");
      $("cell-info").textContent=bin.element.title;
      $("day").value=bin.key;
      $("at").value=hour(bin.from);
      $("invalid").hidden=true;
      if ($("kind").value==="inactive") $("kind").value="active";
    } else $("cell-info").textContent="";
    renderList();
  }

  function renderList(page=0) {
    const query=$("search").value.trim().toLowerCase();
    const scope=$("scope").value, kind=$("kind").value;
    const when=r=>selected ? selected.units.get(r)?.first.t : r.next;
    const items=rows.filter(r=>{
      if (scope && r.scope!==scope) return false;
      if (query && !(r.name+" "+r.target).toLowerCase().includes(query)) return false;
      if (selected && !selected.units.has(r)) return false;
      if (kind==="all") return true;
      if (kind==="active") return r.state==="active";
      if (kind==="unknown") return r.state==="active" && !r.next;
      return r.kind===kind;
    }).sort((a,b)=>(when(a)??Infinity)-(when(b)??Infinity) || a.name.localeCompare(b.name));
    $("count").textContent=value(items.length);
    $("selected").hidden=!selected;
    if (selected) $("selection").textContent="Avvii del "+date(selected.from)+" · "+hour(selected.from)+
      " – "+hour(selected.until)+($("estimates").checked ? " · stime incluse" : " · senza stime relative");
    const columns=["Timer e ambito",selected?"Primo nella fascia":"Prossimo avvio","Regola","Durata mediana","Avvii"+(selected?" nell’ora":" in 7 giorni")];
    const size=12;
    const data=items.slice(page*size,(page+1)*size).map(r=>{
      const cell=el("div");
      const open=button(shortName(r),()=>details(r),"link");
      open.setAttribute("aria-label","Dettagli di "+label(r));
      cell.append(open,el("small",names[r.scope]+(r.serviceState==="failed"?" · ultimo esito negativo":"")));
      const next=when(r);
      const event=selected?.units.get(r);
      const title=next ? stamp(next) : (r.sub==="running" ? "In esecuzione" : "Non previsto");
      const text=next ? (event ? modes[event.first.mode] : next>=stop?"Oltre 7 giorni":"systemd") :
        (r.kind==="inactive" ? "Non attivo" : r.sub==="elapsed"?"Scatto trascorso":"Orario ignoto");
      const counts=event?.n??r.spans.reduce((sum,z)=>sum+z.count,0);
      const history=r.history;
      const durationText=history ? (history.success || history.count)+(history.success?" riusciti":" falliti") :
        r.lastDuration!=null ? "Ultimo giro" : "";
      const rule=r.kind==="inactive" ? r.state :
        r.kind==="after" || r.kind==="relative" ? seconds(r.relative.find(([k])=>k.startsWith("OnUnit"))?.[1]) :
        r.delay>0 ? "Ritardo fino a "+seconds(r.delay) : r.accuracy!=null?"Tolleranza "+seconds(r.accuracy):"";
      return [cell,entry(title,text),entry(kindText(r),rule),entry(seconds(duration(r)),durationText),
              entry(counts?value(counts):"—", counts && (event ? event.first.mode==="estimate" :
                r.spans.some(z=>z.mode==="estimate")) ? "con stime" : "")];
    });
    $("listing").replaceChildren(data.length ? table(columns,data) :
      el("p","Nessun timer corrisponde alla selezione.","empty"));
    pages($("pages"),items.length,page,size,n=>{renderList(n);$("table-title").scrollIntoView({block:"start"});});
  }

  function show(title) {
    $("dialog-title").textContent=title;
    if (!$("detail").open) $("detail").showModal();
    $("detail").scrollTop=0;
    $("dialog-title").focus({preventScroll:true});
  }
  function facts(pairs) {
    const dl=el("dl");
    for (const [k,v] of pairs) if (v!=null) dl.append(el("dt",k),el("dd",v));
    root.append(dl);
  }
  function eventWindow(e) {
    if (e.drift) return "Slittamento ≥ un ciclo";
    if (e.high===e.low) return "Scatto puntuale";
    if (e.mode!=="estimate") return "Fino a "+stamp(e.high);
    return stamp(e.low)+" – "+stamp(e.high);
  }
  function details(r) {
    root.replaceChildren(el("p",r.name+(r.target ? " → "+r.target : "")));
    const hist=r.history, live=r.state==="active";
    const pairs=[["Ambito",names[r.scope]],["Stato",r.state+(r.sub ? " · "+r.sub : "")],
      ["File dell’unità",states[r.file] || r.file]];
    if (live) pairs.push(
      ["Prossimo scatto di systemd",stamp(r.next)],["Ultimo scatto",stamp(r.last)],
      ["Tipo",kindText(r)],["Calendario",r.calendars.join(" · ") || null],
      ...r.relative.map(([k,v])=>[relative[k]||k,seconds(v)]),
      ["Tolleranza",seconds(r.accuracy)],["Ritardo casuale",seconds(r.delay)+(r.fixedDelay?" · fisso sul PC":"")],
      ["Scarto aggiuntivo",r.offset ? seconds(r.offset):null],
      ["Persistente",r.persistent?"Sì":"No"],["Ultimo esito",r.serviceState==="activating"?"In corso":r.result],
      ["Ultima durata completa",r.lastDuration!=null?seconds(r.lastDuration):null]);
    facts(pairs);
    for (const note of r.notes) root.append(el("p",note,"warn"));
    if (!live) root.append(el("p","File senza un timer attivo in questo ambito. Non vengono calcolati avvii."));
    if (live) {
      if (hist) {
        root.append(el("h3","Durate osservate"));
        facts([["Campione",value(hist.success)+" successi su "+value(hist.count)+" giri completi"],
               ["Intervallo",stamp(hist.first)+" – "+stamp(hist.last)],
               ["Mediana",seconds(hist.p50)],["95° percentile",seconds(hist.p95)],["Massimo",seconds(hist.maximum)]]);
        if (!hist.success) root.append(el("p","Solo esiti negativi. La durata di un giro riuscito non è nota.","warn"));
      } else root.append(el("p","Nessuna coppia di inizio e fine disponibile nel journal."));
      root.append(button("Simula uno spostamento",()=>{
        $("detail").close();
        $("omit").value=String(rows.indexOf(r));
        chooseTimer();
        $("at").focus();
      },"primary"));
      const day=document.createElement("select");
      day.setAttribute("aria-label","Giorno delle occorrenze");
      for (const [key,x] of days) day.add(new Option(date(x.start),key));
      day.value=selected?.key || (r.next && days.has(dayKey(r.next)) ? dayKey(r.next) : days.keys().next().value);
      const bar=el("div",null,"bar");
      bar.append(el("h3","Occorrenze"),day);
      const list=el("div"), pager=el("div");
      root.append(bar,list,pager);
      function renderEvents(page=0) {
        const d=days.get(day.value);
        const entries=[...events(r,d.start,d.slots.at(-1).until)].filter(e=>e.t>=d.start || d.start===now);
        const size=10;
        const data=entries.slice(page*size,(page+1)*size).map(e=>[hour(e.t),modes[e.mode],eventWindow(e),
          button("Incroci",()=>checkEvent(r,e),"link")]);
        list.replaceChildren(data.length?table(["Scatto","Fonte","Finestra di partenza","Verifica"],data,true):
          el("p","Nessuna occorrenza prevedibile nella giornata selezionata."));
        pages(pager,entries.length,page,size,renderEvents);
      }
      day.onchange=()=>renderEvents();
      renderEvents();
    }
    show(label(r));
  }

  function chooseTimer() {
    const id=$("omit").value;
    if (id==="") return;
    const r=rows[Number(id)], measure=longer(r);
    if (measure) $("length").value=Math.min(86400,Math.max(1,Math.ceil(measure)));
    const t=selected?.units.get(r)?.first.t ?? r.next;
    if (t && t>=now && t<stop) {
      $("day").value=dayKey(t);
      $("at").value=hour(t);
    }
    $("invalid").hidden=true;
  }
  function proposals() {
    const day=$("day").value, clock=$("at").value;
    const civil=clock.length===5 ? clock+":00" : clock;
    const start=new Date(day+"T"+civil).getTime()/1000;
    if (!Number.isFinite(start) || hour(start)!==civil || dayKey(start)!==day)
      throw Error("Ora non disponibile nel fuso locale per questo giorno.");
    if (start<now || start>=stop) throw Error("Scegli un orario nei sette giorni mostrati.");
    if (hour(start+3600)===civil && dayKey(start+3600)===day)
      throw Error("Quest’ora si ripete al cambio di ora legale. Scegli un orario univoco.");
    const repeat=$("repeat").value;
    const length=$("length").valueAsNumber;
    const plan=[];
    for (let t=start;t<stop;) {
      plan.push({t,low:t,high:t,duration:length,long:length});
      if (repeat==="once") break;
      if (repeat==="hourly") t+=3600;
      else {
        const d=it(t);
        d.setDate(d.getDate()+1);
        t=d.getTime()/1000;
        if (t<stop && (hour(t)!==civil || (hour(t+3600)===civil && dayKey(t+3600)===dayKey(t))))
          throw Error("L’ora quotidiana non esiste o si ripete in uno dei giorni selezionati.");
      }
    }
    return plan;
  }
  function checkEvent(r,e) {
    if (!longer(r)) {
      chooseForTrial(r,e);
      return;
    }
    showMatches([{...e,duration:duration(r),long:longer(r)}],r,true);
  }
  function chooseForTrial(r,e) {
    $("detail").close();
    $("omit").value=String(rows.indexOf(r));
    $("day").value=dayKey(e.t);
    $("at").value=hour(e.t);
    $("invalid").textContent="La durata è sconosciuta. Indica una durata da provare.";
    $("invalid").hidden=false;
    $("length").focus();
  }
  // Index sorted proposals, not every pair of occurrences. Windows with drift
  // longer than a whole cycle are reported separately rather than as conflicts.
  function conflicts(plan,omit) {
    const hits = [], nominal=new Set(), possible=new Set(), drift=[], missing=[];
    for (const r of active) {
      if (r===omit) continue;
      const len=duration(r), p95=longer(r);
      if (!len || (!r.next && r.sub!=="elapsed" && !r.spans.length)) missing.push(r);
      const near=new Set(), maybe=new Set();
      let first=null, unplaced=false;
      function visit(e) {
        const newest=plan.at(-1);
        if (e.low>=newest.high+newest.long) return;
        if (e.drift) { unplaced=true; return; }
        let lo=0, hi=plan.length;
        while (lo<hi) {
          const i=(lo+hi)>>1;
          if (plan[i].high+plan[i].long<=e.low) lo=i+1;
          else hi=i;
        }
        for (let i=lo;i<plan.length;i++) {
          const a=plan[i];
          if (a.low>=e.high+(p95||.001)) break;
          if (a.high+a.long<=e.low) continue;
          first??={when:a.t,other:e.t,mode:e.mode};
          maybe.add(i);
          possible.add(i);
          if (len && a.t<e.t+len && e.t<a.t+a.duration) {
            near.add(i);
            nominal.add(i);
          }
        }
      }
      if (r.serviceSince && ["active","activating","deactivating"].includes(r.serviceState)) {
        const u=r.serviceSince;
        if (u<=now && p95 && u+p95>now) visit({low:u,high:u,t:u,mode:"running"});
        else unplaced=true;
      }
      for (const e of events(r)) visit(e);
      if (unplaced) drift.push(r);
      if (maybe.size) hits.push({r,first,near:near.size,extra:maybe.size-near.size});
    }
    hits.sort((a,b)=>b.near-a.near || b.extra-a.extra || a.first.when-b.first.when);
    return {hits,nominal:nominal.size,possible:possible.size,drift,missing};
  }
  function showMatches(plan,omit,linked=false) {
    const {hits,nominal,possible,drift,missing}=conflicts(plan,omit);
    root.replaceChildren(el("p",stamp(plan[0].t)+" · "+seconds(plan[0].duration)+
      (omit?" · escluso "+label(omit):" · nuovo timer")));
    if (linked) {
      root.append(button("Torna al timer",()=>details(omit),"link"));
      root.append(el("p",eventWindow(plan[0])+". La simulazione usa anche il 95° percentile della durata."));
      if (plan[0].drift) root.append(el("p","La partenza scelta è solo indicativa. Lo scarto può superare un ciclo.","warn"));
    } else {
      root.append(el("p","Partenze di prova puntuali. Durata fissa, senza ritardo aggiunto. I filtri della mappa non escludono gli altri timer."));
    }
    facts([["Partenze esaminate",value(plan.length)],["Incroci all’ora nominale",value(nominal)+" su "+value(plan.length)],
      ["Solo nelle finestre possibili",value(possible-nominal)+" su "+value(plan.length)]]);
    if (plan.at(-1).high+plan.at(-1).long>stop)
      root.append(el("p","L’ultima prova supera l’orizzonte. I dati successivi non sono disponibili.","warn"));
    if (plan.length>1 && plan.some((p,i)=>i && p.t<plan[i-1].t+plan[i-1].long))
      root.append(el("p","La durata supera la distanza tra due prove. Un timer non riavvia lo stesso servizio mentre è attivo.","warn"));
    if (hits.length) {
      root.append(el("h3","Servizi che possono essere in esecuzione"));
      const entries=hits.map(({r,first,near,extra})=>{
        const cell=el("div");
        cell.append(button(shortName(r),()=>details(r),"link"),
          el("small",names[r.scope]+" · "+(first.mode==="running"?"Già in corso":modes[first.mode])));
        return [cell,entry(stamp(first.when),"Altro avvio "+stamp(first.other)),String(near),String(extra)];
      });
      root.append(table(["Timer","Prima prova coinvolta","Nominali","Solo possibili"],entries,true));
    } else root.append(el("p","Nessun incrocio individuato con le durate e gli orari disponibili."));
    root.append(el("p","Ogni riga conta le partenze di prova coinvolte almeno una volta. Gli incroci nominali usano gli orari indicati e le mediane. Quelli possibili includono tolleranza, ritardo e durata al 95° percentile."));
    for (const [items,description] of [[drift,"Orario troppo incerto per una parte del periodo"],
                                       [missing,"Durata o prossima partenza mancante"]]) {
      if (!items.length) continue;
      const section=el("details",null,"guide");
      section.append(el("summary",description+" ("+items.length+")"),
        el("p",items.map(label).join(" · ")));
      root.append(section);
    }
    if (drift.length || missing.length || notes.length)
      root.append(el("p","Le incertezze impediscono di garantire una fascia libera.","warn"));
    show("Incroci potenziali");
  }

  function start() {
    const system=active.filter(r=>r.scope==="system").length;
    const measured=active.filter(r=>duration(r)!=null).length;
    $("coverage").textContent=active.length+" attivi · "+system+" di sistema · "+
      (active.length-system)+" utente · "+measured+" con durata misurata";
    $("snapshot").textContent=stamp(now)+" · "+Intl.DateTimeFormat().resolvedOptions().timeZone;
    $("foot").textContent="Da "+stamp(now)+" a "+stamp(stop)+" · "+(rows.length-active.length)+
      " voci non attive o alias. Riapri “Calendario timer Fedora” dal menu applicazioni per aggiornare.";
    if (Date.now()/1000-now>900) notes.push("Fotografia del "+stamp(now)+". Riapri “Calendario timer Fedora” per ricalcolare le date.");
    $("warnings").hidden=notes.length===0;
    for (const note of notes) $("warnings").append(el("p",note));
    selectOption("omit","Nuovo timer","");
    for (const r of [...active].sort((a,b)=>a.name.localeCompare(b.name))) selectOption("omit",label(r),String(rows.indexOf(r)));
    for (const [key,x] of days) selectOption("day",date(x.start),key);
    const nextMinute=Math.ceil((now+60)/60)*60;
    $("day").value=dayKey(nextMinute);
    $("at").value=hour(nextMinute);
    $("omit").onchange=chooseTimer;
    $("am").onclick=()=>half(false);
    $("pm").onclick=()=>half(true);
    narrow.addEventListener("change",()=>half(cursor.h>=12));
    $("clear").onclick=()=>selectHour(null);
    $("close").onclick=()=>$("detail").close();
    $("search").oninput=()=>renderList();
    $("scope").onchange=()=>renderList();
    $("kind").onchange=()=>{
      if (["inactive","unknown","all"].includes($("kind").value)) selectHour(null);
      else renderList();
    };
    $("estimates").onchange=()=>{paint();renderList();};
    $("trial").onsubmit=e=>{
      e.preventDefault();
      $("invalid").hidden=true;
      let plan;
      try {plan=proposals();}
      catch (err) {
        $("invalid").textContent=err.message;
        $("invalid").hidden=false;
        return;
      }
      const omit=$("omit").value;
      showMatches(plan,omit===""?null:rows[Number(omit)]);
    };
    paint();
    half(cursor.h>=12);
    renderList();
  }
  start();
})();
