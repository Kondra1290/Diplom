import {
  Body,
  Controller,
  Delete,
  Get,
  Ip,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Patch,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { randomBytes } from 'node:crypto';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { AccessService } from './access.service';
import { ExecutePostgresSqlDto } from './dto/execute-postgres-sql.dto';
import { CreatePostgresManagedAccountDto } from './dto/create-postgres-managed-account.dto';

@Controller('postgres/:sessionId')
@UseGuards(ClientCertificateGuard)
export class PostgresResourceController {
  constructor(private readonly accessService: AccessService) {}

  @Get()
  async page(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    await this.accessService.requirePostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    const nonce = randomBytes(18).toString('base64url');
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'`,
    );
    response.type('html').send(this.createPage(sessionId, nonce));
  }

  @Get('api/tables')
  listTables(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.listPostgresTables(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
  }

  @Get('api/objects')
  listObjects(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.listPostgresObjects(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
  }

  @Post('api/sql')
  executeSql(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: ExecutePostgresSqlDto,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.executePostgresSql(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      body.sql,
      ipAddress,
    );
  }

  @Post('api/managed-accounts')
  createManagedAccount(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: CreatePostgresManagedAccountDto,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.createPostgresManagedAccount(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      body,
      ipAddress,
    );
  }

  @Get('api/tables/:table/rows')
  readTable(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('table') table: string,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.readPostgresTable(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      table,
      ipAddress,
    );
  }

  @Post('api/tables/:table/rows')
  insertRow(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('table') table: string,
    @Body() body: { values?: unknown },
    @Ip() ipAddress: string,
  ) {
    return this.accessService.insertPostgresRow(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      table,
      body.values,
      ipAddress,
    );
  }

  @Patch('api/tables/:table/rows/:rowId')
  updateRow(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('table') table: string,
    @Param('rowId', ParseIntPipe) rowId: number,
    @Body() body: { values?: unknown },
    @Ip() ipAddress: string,
  ) {
    return this.accessService.updatePostgresRow(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      table,
      rowId,
      body.values,
      ipAddress,
    );
  }

  @Delete('api/tables/:table/rows/:rowId')
  deleteRow(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('table') table: string,
    @Param('rowId', ParseIntPipe) rowId: number,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.deletePostgresRow(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      table,
      rowId,
      ipAddress,
    );
  }

  private createPage(
    sessionId: string,
    nonce: string,
    canManageAccounts = false,
  ): string {
    return `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PostgreSQL — SQL-консоль</title><style nonce="${nonce}">
:root{color-scheme:light;--ink:#0f2446;--muted:#64748b;--line:#dbe4f0;--panel:#fff;--blue:#2864ed;--blue-dark:#1749bb;--danger:#b42318}*{box-sizing:border-box}body{font-family:Inter,Segoe UI,system-ui,sans-serif;margin:0;background:#eef3fa;color:var(--ink);height:100vh;overflow:hidden}button,textarea,input,select{font:inherit}.shell{height:100vh;display:grid;grid-template-rows:auto 1fr}.topbar{display:flex;align-items:center;justify-content:space-between;gap:18px;padding:16px 22px;background:var(--panel);border-bottom:1px solid var(--line)}h1{font-size:21px;margin:0}.topmeta{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.badge{display:inline-flex;padding:6px 10px;border-radius:999px;background:#eaf8ef;color:#146c3c;font-size:12px;font-weight:700}.workspace{min-height:0;display:grid;grid-template-columns:minmax(240px,300px) minmax(0,1fr);gap:14px;padding:18px}.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:0 8px 24px #16345c0a}.sidebar{min-width:0;min-height:0;padding:14px;display:flex;flex-direction:column;overflow:hidden}.sidebar-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}.sidebar h2{font-size:16px;margin:0}.sidebar-head button{padding:7px 10px}.objects{min-height:0;overflow:auto}.object-group{border-top:1px solid #edf1f7}.object-group summary{cursor:pointer;padding:10px 3px;font-size:13px;font-weight:800;list-style-position:inside}.object-list{display:grid;gap:3px;padding:0 0 9px 15px}.object-item{min-width:0;padding:6px 8px;border-radius:7px;background:#f6f8fc;font:12px/1.35 Consolas,Cascadia Code,monospace;overflow-wrap:anywhere}.object-detail{display:block;margin-top:2px;color:var(--muted);font:11px/1.3 Inter,Segoe UI,system-ui,sans-serif}.main{height:100%;min-width:0;min-height:0;overflow:hidden;display:flex;flex-direction:column}.editor-card{height:min(390px,52vh);min-height:210px;max-height:calc(100% - 190px);padding:14px;display:flex;flex-direction:column;flex:none}.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;flex:none}button{cursor:pointer;border:1px solid var(--line);background:#f2f5fa;color:var(--ink);padding:9px 13px;border-radius:9px;font-weight:700}button:hover{background:#e8eef8}button.primary{background:var(--blue);border-color:var(--blue);color:#fff}button.primary:hover{background:var(--blue-dark)}button:disabled{opacity:.55;cursor:wait}.shortcut{margin-left:auto;color:var(--muted);font-size:12px}textarea{display:block;width:100%;min-height:90px;flex:1;resize:none;border:1px solid #bac8da;border-radius:10px;padding:14px;background:#0f1e36;color:#eaf2ff;font:14px/1.55 Consolas,Cascadia Code,monospace;tab-size:2;outline:none}textarea:focus{border-color:#5a88f3;box-shadow:0 0 0 3px #2864ed20}.status{min-height:24px;margin:10px 2px 0;color:var(--muted);font-size:13px;flex:none}.status.error{color:var(--danger)}.splitter{height:16px;flex:none;cursor:row-resize;position:relative;touch-action:none}.splitter:before{content:"";position:absolute;left:calc(50% - 42px);top:7px;width:84px;height:3px;border-radius:4px;background:#aebbd0}.splitter:hover:before,.splitter.dragging:before{background:var(--blue)}.result-card{flex:1;min-height:160px;padding:14px;display:flex;flex-direction:column;overflow:hidden}.result-head{display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:10px;flex:none}.result-command{font-weight:800}.result-meta{color:var(--muted);font-size:12px}.result-body{flex:1;min-height:0;overflow:auto}.table-wrap{height:100%;overflow:auto;border:1px solid var(--line);border-radius:9px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:9px 11px;border-bottom:1px solid #e8edf5;border-right:1px solid #eef2f7;vertical-align:top;max-width:480px;white-space:pre-wrap;overflow-wrap:anywhere}th{position:sticky;top:0;background:#f3f6fb;z-index:1}.empty{color:var(--muted);padding:22px;text-align:center}.output-error{color:var(--danger);padding:16px;background:#fff1f1;border-radius:9px;white-space:pre-wrap;overflow-wrap:anywhere}.truncate{padding:8px 10px;background:#fff4e5;color:#8a4b08;border-radius:8px;margin-top:8px;font-size:12px}.account-dialog[hidden]{display:none}.account-dialog{position:fixed;inset:0;z-index:20;background:#0f244677;display:grid;place-items:center;padding:20px}.account-panel{width:min(520px,100%);background:#fff;border-radius:16px;padding:22px;box-shadow:0 18px 60px #07162f55}.account-panel h2{margin:0 0 16px}.account-fields{display:grid;gap:13px}.account-fields label{display:grid;gap:6px;font-weight:700}.account-fields input,.account-fields select{width:100%;padding:10px 12px;border:1px solid #bac8da;border-radius:9px;background:#fff}.account-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}.account-message{min-height:22px;margin-top:12px;color:#146c3c}.account-message.error{color:var(--danger)}@media(max-width:780px){body{overflow:auto}.shell{height:auto;min-height:100vh}.workspace{grid-template-columns:1fr;grid-template-rows:240px minmax(600px,1fr)}.topbar{align-items:flex-start}.editor-card{height:360px;max-height:calc(100% - 180px)}.shortcut{display:none}.toolbar{gap:6px}button{padding:8px 10px}}
:root{--sidebar-width:300px}.workspace{grid-template-columns:var(--sidebar-width) 12px minmax(0,1fr);gap:0}.sidebar-splitter{width:12px;cursor:col-resize;position:relative;touch-action:none}.sidebar-splitter:before{content:"";position:absolute;left:5px;top:calc(50% - 42px);width:3px;height:84px;border-radius:4px;background:#aebbd0}.sidebar-splitter:hover:before,.sidebar-splitter.dragging:before{background:var(--blue)}.objects{padding-right:3px}.tree-node{font-size:13px}.tree-node summary{cursor:pointer;padding:6px 4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.tree-node>summary{font-weight:700}.tree-children{margin-left:11px;padding-left:9px;border-left:1px solid #dce5f0}.tree-leaf{padding:5px 7px;margin:2px 0;border-radius:6px;background:#f6f8fc;font:12px/1.35 Consolas,Cascadia Code,monospace;overflow-wrap:anywhere}.tree-detail{display:block;margin-top:2px;color:var(--muted);font:11px/1.3 Inter,Segoe UI,system-ui,sans-serif}@media(max-width:780px){.workspace{grid-template-columns:1fr;grid-template-rows:240px minmax(600px,1fr)}.sidebar-splitter{display:none}}
</style></head>
<body><div class="shell"><header class="topbar"><h1>PostgreSQL · SQL-консоль</h1><div class="topmeta"><span id="role" class="badge">Защищённая сессия</span>${canManageAccounts ? '<button id="open-account" class="primary" type="button">Создать учётную запись</button>' : ''}</div></header><div id="workspace" class="workspace"><aside class="card sidebar"><div class="sidebar-head"><h2>Обозреватель</h2><button id="refresh-objects" type="button">Обновить</button></div><div id="objects" class="objects"><div class="empty">Загрузка…</div></div></aside><div id="sidebar-splitter" class="sidebar-splitter" role="separator" aria-label="Изменить ширину обозревателя" aria-orientation="vertical" tabindex="0"></div><main id="main" class="main"><section id="editor-card" class="card editor-card"><div class="toolbar"><button id="run" class="primary">Выполнить</button><button id="clear">Очистить</button><span class="shortcut">Выделение или весь текст · Ctrl + Enter</span></div><textarea id="sql" spellcheck="false" aria-label="SQL-запрос">SELECT current_user, session_user;</textarea><div id="status" class="status">SQL-консоль готова.</div></section><div id="splitter" class="splitter" role="separator" aria-label="Изменить высоту SQL-консоли" aria-orientation="horizontal" tabindex="0"></div><section id="result-card" class="card result-card"><div class="result-head"><span id="result-command" class="result-command">Результат</span><span id="result-meta" class="result-meta">Команды ещё не выполнялись</span></div><div id="result-body" class="result-body"><div class="empty">Результат последней команды появится здесь.</div></div></section></main></div></div>${canManageAccounts ? '<div id="account-dialog" class="account-dialog" hidden><form id="account-form" class="account-panel"><h2>Новая PostgreSQL-учётная запись</h2><div class="account-fields"><label>Имя роли<input id="account-username" name="username" required minlength="3" maxlength="31" pattern="[a-z][a-z0-9_]*" autocomplete="off" placeholder="например, petrov"></label><label>Права PostgreSQL<select id="account-profile" name="privilegeProfile"><option value="connect_only">Только вход, без доступа к данным</option><option value="query_only">Только DQL</option><option value="developer">DQL, DML, DDL и TCL в схеме demo</option><option value="delegated_admin">DQL, DML, DDL, TCL и ограниченное управление ролями</option></select></label></div><div id="account-message" class="account-message"></div><div class="account-actions"><button id="cancel-account" type="button">Отмена</button><button id="create-account" class="primary" type="submit">Создать и сохранить в Vault</button></div></form></div>' : ''}
<script nonce="${nonce}">
const base='/postgres/${sessionId}/api';const el=id=>document.getElementById(id);const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
let csrfTokenPromise;async function csrfToken(){if(!csrfTokenPromise)csrfTokenPromise=fetch('/csrf-token',{cache:'no-store',credentials:'include',headers:{Accept:'application/json'}}).then(async response=>{const data=await response.json().catch(()=>({}));if(!response.ok||!data.csrfToken)throw new Error('Не удалось получить CSRF-токен');return data.csrfToken}).catch(error=>{csrfTokenPromise=undefined;throw error});return csrfTokenPromise}async function api(path,options={}){const method=String(options.method||'GET').toUpperCase();const headers={'Content-Type':'application/json',...(options.headers||{})};if(!['GET','HEAD','OPTIONS'].includes(method))headers['X-CSRF-Token']=await csrfToken();const response=await fetch(base+path,{cache:'no-store',credentials:'include',...options,headers});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(Array.isArray(data.message)?data.message.join(' '):data.message||('HTTP '+response.status));return data}
function setStatus(message,error=false){el('status').className='status'+(error?' error':'');el('status').textContent=message}
function valueText(value){if(value===null)return 'NULL';if(typeof value==='object')return JSON.stringify(value,null,2);return String(value)}
  const catalogKinds=[{label:'Tables',kinds:['table','partitioned_table']},{label:'Functions',kinds:['function']},{label:'Процедуры',kinds:['procedure']},{label:'Materialized Views',kinds:['materialized_view']},{label:'Views',kinds:['view']},{label:'Trigger Functions',kinds:['trigger_function']}];
function treeBranch(label,content,open=false){return '<details class="tree-node"'+(open?' open':'')+'><summary>'+escapeHtml(label)+'</summary><div class="tree-children">'+content+'</div></details>'}
function treeLeaf(item){return '<div class="tree-leaf">'+escapeHtml(item.name)+(item.detail?'<span class="tree-detail">'+escapeHtml(item.detail)+'</span>':'')+'</div>'}
function renderObjects(catalog){const items=Array.isArray(catalog.objects)?catalog.objects:[];const schemaNames=Array.from(new Set(items.filter(item=>item.kind==='schema').map(item=>item.name).concat(items.map(item=>item.schema).filter(Boolean)))).sort();const schemas=schemaNames.map(schema=>{const categories=catalogKinds.map(category=>{const matches=items.filter(item=>item.schema===schema&&category.kinds.includes(item.kind));return treeBranch(category.label+' ('+matches.length+')',matches.length?matches.map(treeLeaf).join(''):'<div class="tree-leaf">Нет объектов</div>')}).join('');return treeBranch(schema,categories)}).join('');const schemasBranch=treeBranch('Schemas ('+schemaNames.length+')',schemas||'<div class="tree-leaf">Нет доступных схем</div>',true);const databaseBranch=treeBranch(catalog.database,schemasBranch,true);const databasesBranch=treeBranch('Databases (1)',databaseBranch,true);const serverLabel=catalog.server.host+':'+catalog.server.port;el('objects').innerHTML=treeBranch('Servers (1)',treeBranch(serverLabel,databasesBranch,true),true)}
async function loadObjects(){const button=el('refresh-objects');button.disabled=true;try{renderObjects(await api('/objects'))}catch(error){el('objects').innerHTML='<div class="output-error">'+escapeHtml(error.message||String(error))+'</div>'}finally{button.disabled=false}}
function selectedSql(){const editor=el('sql');return editor.selectionStart!==editor.selectionEnd?editor.value.slice(editor.selectionStart,editor.selectionEnd):editor.value}
function renderResult(execution){el('role').textContent='Роль: '+execution.databaseRole;const result=execution.results.at(-1);const command=result?.command||execution.commands.at(-1)||'Команда';el('result-command').textContent=command;if(!result){el('result-meta').textContent='Строк: 0';el('result-body').innerHTML='<div class="empty">Команда выполнена без набора результатов.</div>';return}el('result-meta').textContent='Последняя команда · строк: '+(result.rowCount===null?result.rows.length:result.rowCount);if(!result.fields.length){el('result-body').innerHTML='<div class="empty">Команда выполнена.</div>';return}const head=result.fields.map(field=>'<th>'+escapeHtml(field.name)+'</th>').join('');const rows=result.rows.map(row=>'<tr>'+result.fields.map(field=>'<td>'+escapeHtml(valueText(row[field.name]))+'</td>').join('')+'</tr>').join('');const warning=result.truncated?'<div class="truncate">Показаны первые 1000 строк результата.</div>':'';el('result-body').innerHTML='<div class="table-wrap"><table><thead><tr>'+head+'</tr></thead><tbody>'+rows+'</tbody></table></div>'+warning}
function renderError(error){el('result-command').textContent='Ошибка';el('result-meta').textContent='Команда не выполнена';el('result-body').innerHTML='<div class="output-error">'+escapeHtml(error.message||String(error))+'</div>'}
async function executeText(sql){const text=String(sql||'').trim();if(!text){const error=new Error('Введите SQL-команду.');setStatus(error.message,true);renderError(error);return}const run=el('run');run.disabled=true;setStatus('Выполнение…');const started=performance.now();try{const execution=await api('/sql',{method:'POST',body:JSON.stringify({sql:text})});renderResult(execution);setStatus('Выполнено за '+Math.round(performance.now()-started)+' мс. Команды: '+(execution.commands.join(', ')||'—'));void loadObjects()}catch(error){setStatus(error.message||String(error),true);renderError(error)}finally{run.disabled=false}}
function resizeEditor(height){const main=el('main');const minimum=210;const maximum=Math.max(minimum,main.getBoundingClientRect().height-190);el('editor-card').style.height=Math.min(maximum,Math.max(minimum,height))+'px'}
function resizeSidebar(width){const workspace=el('workspace');const maximum=Math.max(220,Math.min(520,workspace.getBoundingClientRect().width-420));document.documentElement.style.setProperty('--sidebar-width',Math.min(maximum,Math.max(220,width))+'px')}
${canManageAccounts ? "const accountDialog=el('account-dialog');const accountMessage=el('account-message');el('open-account').addEventListener('click',()=>{accountMessage.textContent='';accountMessage.className='account-message';accountDialog.hidden=false;el('account-username').focus()});el('cancel-account').addEventListener('click',()=>{accountDialog.hidden=true});el('account-form').addEventListener('submit',async event=>{event.preventDefault();const submit=el('create-account');submit.disabled=true;accountMessage.textContent='Создание роли и сохранение секрета…';accountMessage.className='account-message';try{const created=await api('/managed-accounts',{method:'POST',body:JSON.stringify({username:el('account-username').value,privilegeProfile:el('account-profile').value})});accountMessage.textContent='Учётная запись '+created.username+' создана. Теперь её можно назначить пользователю PAM в консоли управления.';el('account-username').value=''}catch(error){accountMessage.textContent=error.message||String(error);accountMessage.className='account-message error'}finally{submit.disabled=false}});" : ''}
el('run').addEventListener('click',()=>executeText(selectedSql()));el('clear').addEventListener('click',()=>{el('sql').value='';el('sql').focus()});el('refresh-objects').addEventListener('click',()=>void loadObjects());el('sql').addEventListener('keydown',event=>{if((event.ctrlKey||event.metaKey)&&event.key==='Enter'){event.preventDefault();executeText(selectedSql())}});const splitter=el('splitter');splitter.addEventListener('pointerdown',event=>{event.preventDefault();splitter.classList.add('dragging');splitter.setPointerCapture(event.pointerId)});splitter.addEventListener('pointermove',event=>{if(!splitter.hasPointerCapture(event.pointerId))return;resizeEditor(event.clientY-el('main').getBoundingClientRect().top)});splitter.addEventListener('pointerup',event=>{if(splitter.hasPointerCapture(event.pointerId))splitter.releasePointerCapture(event.pointerId);splitter.classList.remove('dragging')});splitter.addEventListener('pointercancel',()=>splitter.classList.remove('dragging'));splitter.addEventListener('keydown',event=>{if(event.key!=='ArrowUp'&&event.key!=='ArrowDown')return;event.preventDefault();resizeEditor(el('editor-card').getBoundingClientRect().height+(event.key==='ArrowUp'?-24:24))});const sidebarSplitter=el('sidebar-splitter');sidebarSplitter.addEventListener('pointerdown',event=>{event.preventDefault();sidebarSplitter.classList.add('dragging');sidebarSplitter.setPointerCapture(event.pointerId)});sidebarSplitter.addEventListener('pointermove',event=>{if(!sidebarSplitter.hasPointerCapture(event.pointerId))return;resizeSidebar(event.clientX-el('workspace').getBoundingClientRect().left)});sidebarSplitter.addEventListener('pointerup',event=>{if(sidebarSplitter.hasPointerCapture(event.pointerId))sidebarSplitter.releasePointerCapture(event.pointerId);sidebarSplitter.classList.remove('dragging')});sidebarSplitter.addEventListener('pointercancel',()=>sidebarSplitter.classList.remove('dragging'));sidebarSplitter.addEventListener('keydown',event=>{if(event.key!=='ArrowLeft'&&event.key!=='ArrowRight')return;event.preventDefault();const current=document.querySelector('.sidebar').getBoundingClientRect().width;resizeSidebar(current+(event.key==='ArrowLeft'?-24:24))});window.addEventListener('resize',()=>{resizeEditor(el('editor-card').getBoundingClientRect().height);resizeSidebar(document.querySelector('.sidebar').getBoundingClientRect().width)});void loadObjects();
</script></body></html>`;
  }
}
