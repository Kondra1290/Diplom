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

  private createPage(sessionId: string, nonce: string): string {
    return `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PostgreSQL — защищённая сессия</title><style nonce="${nonce}">
body{font-family:system-ui,sans-serif;margin:0;background:#f3f6fb;color:#10213d}main{max-width:1180px;margin:32px auto;background:#fff;border-radius:18px;padding:28px;box-shadow:0 12px 40px #18335d18}h1{margin-top:0}.toolbar{display:flex;gap:12px;align-items:center;flex-wrap:wrap}select,button,input{font:inherit;padding:9px 12px;border:1px solid #cbd5e1;border-radius:8px}button{cursor:pointer;background:#2563eb;color:white;border:0}button.danger{background:#b91c1c}table{width:100%;border-collapse:collapse;margin-top:18px}th,td{text-align:left;padding:10px;border-bottom:1px solid #e2e8f0;vertical-align:top}.badge{display:inline-block;padding:5px 9px;border-radius:999px;background:#dcfce7;color:#166534}.muted{color:#64748b}.error{color:#b91c1c}.editor{margin-top:22px;padding:18px;background:#f8fafc;border-radius:12px}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin:12px 0}</style></head>
<body><main><h1>PostgreSQL</h1><div id="mode" class="badge">Загрузка…</div><div class="toolbar"><label>Таблица <select id="tables"></select></label><button id="refresh">Обновить</button></div><p id="message" class="muted"></p><div id="content"></div><section id="editor" class="editor" hidden><h2>Добавить запись</h2><div id="fields" class="fields"></div><button id="insert">Добавить</button></section></main>
<script nonce="${nonce}">
const base='/postgres/${sessionId}/api';let current;const el=id=>document.getElementById(id);const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
async function api(path,options={}){const response=await fetch(base+path,{cache:'no-store',headers:{'Content-Type':'application/json'},...options});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(Array.isArray(data.message)?data.message.join(' '):data.message||('HTTP '+response.status));return data}
async function loadTables(){const tables=await api('/tables');el('tables').innerHTML=tables.map(t=>'<option value="'+escapeHtml(t.name)+'">'+escapeHtml(t.name)+'</option>').join('');if(tables.length){el('message').textContent='';await loadTable(tables[0].name)}else{el('mode').textContent='Нет доступных таблиц';el('message').textContent='В схеме demo нет таблиц, доступных этой учётной записи.'}}
async function loadTable(name){current=await api('/tables/'+encodeURIComponent(name)+'/rows');el('mode').textContent=current.accessMode==='read_write'?'Чтение и изменение · '+current.databaseRole:'Только чтение · '+current.databaseRole;el('editor').hidden=current.accessMode!=='read_write';render()}
function render(){const columns=current.columns;const head=columns.map(c=>'<th>'+escapeHtml(c.name)+'</th>').join('')+(current.accessMode==='read_write'?'<th>Действия</th>':'');const rows=current.rows.map(row=>'<tr>'+columns.map(c=>'<td>'+escapeHtml(row[c.name])+'</td>').join('')+(current.accessMode==='read_write'?'<td><button data-edit="'+row.id+'">Изменить</button> <button class="danger" data-delete="'+row.id+'">Удалить</button></td>':'')+'</tr>').join('');el('content').innerHTML='<table><thead><tr>'+head+'</tr></thead><tbody>'+rows+'</tbody></table>';el('fields').innerHTML=columns.filter(c=>c.writable).map(c=>'<label>'+escapeHtml(c.name)+'<input data-column="'+escapeHtml(c.name)+'"></label>').join('')}
el('tables').addEventListener('change',e=>loadTable(e.target.value).catch(showError));el('refresh').addEventListener('click',()=>loadTable(el('tables').value).catch(showError));el('insert').addEventListener('click',async()=>{try{const values={};document.querySelectorAll('[data-column]').forEach(input=>values[input.dataset.column]=input.value);await api('/tables/'+encodeURIComponent(current.table)+'/rows',{method:'POST',body:JSON.stringify({values})});await loadTable(current.table);el('message').textContent='Запись добавлена.'}catch(error){showError(error)}});el('content').addEventListener('click',async event=>{const edit=event.target.dataset.edit;const remove=event.target.dataset.delete;try{if(remove&&confirm('Удалить запись '+remove+'?'))await api('/tables/'+encodeURIComponent(current.table)+'/rows/'+remove,{method:'DELETE'});if(edit){const row=current.rows.find(item=>String(item.id)===edit);const values={};for(const column of current.columns.filter(item=>item.writable)){const value=prompt(column.name,String(row[column.name]??''));if(value===null)return;values[column.name]=value}await api('/tables/'+encodeURIComponent(current.table)+'/rows/'+edit,{method:'PATCH',body:JSON.stringify({values})})}if(edit||remove)await loadTable(current.table)}catch(error){showError(error)}});function showError(error){el('message').className='error';el('message').textContent=error.message}loadTables().catch(showError);
</script></body></html>`;
  }
}
