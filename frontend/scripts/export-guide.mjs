import { writeFileSync } from 'node:fs'
import { guide } from '../src/lib/guide.ts'

const esc = s => s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const count = i => String(i + 1).padStart(2,'0')
const html = `<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MSTI · Инструкция по работе</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f5f4;color:#182928;font:16px/1.6 system-ui,sans-serif}
header{background:#102c2c;color:#fff;padding:36px max(5%,(100% - 1120px)/2)}
header strong,small{font-size:12px;letter-spacing:.13em;color:#83e2bb}h1{font-size:clamp(28px,4vw,42px);line-height:1.12;margin:18px 0 12px;letter-spacing:-.04em}header p{color:#d2e6df;margin:0}
main{max-width:1180px;display:grid;grid-template-columns:290px 1fr;gap:32px;padding:30px;margin:auto}
aside{position:sticky;top:22px;max-height:93vh;overflow:auto}a{color:#254743;text-decoration:none;padding:9px 2px;display:flex;gap:12px;font-size:14px}a:hover{color:#087057;text-decoration:underline}
input,button{font:inherit;border:1px solid #bdd2cb;border-radius:8px;padding:10px;width:100%;background:white;color:#153c34;margin:0 0 12px}
button{cursor:pointer;background:#164e43;color:white;margin-top:18px}article{background:white;border:1px solid #dce6e2;border-radius:14px;padding:clamp(18px,3vw,36px);margin-bottom:20px;scroll-margin-top:22px}
article:target{border-color:#219477}h2{font-size:23px;line-height:1.3;margin:0 0 18px;letter-spacing:-.03em}b,li::marker{color:#137659;font-weight:650}ol{padding-left:24px}li{padding:0 0 10px 6px}
article p{background:#edf8f4;padding:16px;border-left:3px solid #39a67d;margin:0;font-size:15px} [hidden]{display:none!important}
@media(max-width:800px){main{display:block;padding:16px}aside{position:static;max-height:none;margin-bottom:12px}}
@media print{body,header{background:white;color:black;font-size:11pt}header{padding:0}header p,header strong{color:black}main{display:block;padding:0}aside{display:none}article{break-inside:avoid;padding:15px 0;border:none}h2{font-size:16pt}}
</style>
<header><strong>MAILSEC INTELLIGENCE &nbsp; / &nbsp; MSTI</strong><h1>Инструкция по работе</h1>
<p>От первого входа до проверки доставки • Руководство аналитика и администратора</p></header>
<main><aside><input type="search" aria-label="Поиск по инструкции" placeholder="Поиск по инструкции">
<nav>${guide.map((c,i)=>`<a href="#${c.id}"><b>${count(i)}</b>${esc(c.title)}</a>`).join('')}</nav>
<button type="button">Распечатать инструкцию</button></aside>
<div><p role="status" hidden>Ничего не найдено. Очистите поле поиска и попробуйте снова.</p>
${guide.map((c,i)=>`<article id="${c.id}"><h2><b>${count(i)}</b> &nbsp;${esc(c.title)}</h2><ol>${c.steps.map(s=>'<li>'+esc(s)+'</li>').join('')}</ol><p>${esc(c.note)}</p></article>`).join('')}
</div></main>
<script>
const search=document.querySelector('input'),printButton=document.querySelector('button')
search.oninput=()=>{
  let shown=0
  const term=search.value.trim().toLowerCase()
  for(const a of document.querySelectorAll('nav a')){
    const chapter=document.querySelector(a.hash)
    a.hidden=chapter.hidden=!chapter.textContent.toLowerCase().includes(term)
    if(!a.hidden) shown++
  }
  document.querySelector('[role=status]').hidden=shown>0
  printButton.disabled=!shown
  printButton.textContent=term?'Распечатать найденное':'Распечатать инструкцию'
}
printButton.onclick=()=>window.print()
</script></html>`
writeFileSync(process.argv[2] || 'MSTI-guide.html',html)
