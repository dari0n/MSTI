export function tourSteps(permissions:string[]) {
  const sources=permissions.includes('source:read')
  return [
    {target:'finder',title:'Найдите нужное за пару секунд',text:'Нажмите Ctrl или ⌘ вместе с K. Введите номер CVE или название раздела и нажмите Enter.'},
    {route:'/',need:'dashboard:read',target:'home',title:'Соберите свою главную',text:'Выберите полезные блоки и поменяйте их порядок стрелками. Скрытие блока Telegram не отключит отправку.'},
    {route:'/vulnerabilities',need:'vulnerability:read',target:'views',title:'Начните со свежих записей',text:'Звёздочка сохраняет карточку. В «Есть изменения» собраны обновления избранного. При возвращении вы увидите отметку, где остановились.'},
    {route:'/vulnerabilities',need:'vulnerability:read',target:'tags',title:'Сузьте выборку',text:'Раскройте «Теги» и выберите продукт и компонент. Например, Exchange и OWA. В результатах останутся записи с обоими тегами.'},
    {route:'/vulnerabilities',need:'vulnerability:read',target:'columns',title:'Настройте таблицу',text:'Скройте ненужные столбцы, измените ширину и порядок. Новые записи появятся в уведомлении. Нажмите на него, когда будете готовы обновить список.'},
    {route:'/vulnerabilities',need:'vulnerability:read',target:'feed',title:'Откройте карточку',text:'Нажмите на номер уязвимости. В «Событиях» видны ключевые даты, в «Истории» — изменения. Флажки в таблице позволяют работать с группой записей.'},
    {route:'/statistics',need:'vulnerability:read',target:'reports',title:'Посмотрите динамику',text:'Выберите день и уровень CVSS на тепловой карте.'+(sources?' В «Доступности источников» проверьте, где сбор остановился или даёт ошибки.':'')},
    {route:'/settings',target:'preferences',title:'Сделайте интерфейс удобным',text:'Здесь меняются тема, цвета тегов, горячие клавиши и восстановление ленты. Чтобы повторить знакомство, откройте «Инструкцию».'},
  ].filter(step=>!step.need||permissions.includes(step.need))
}

export function positionCard(w:number,h:number,box:{top:number;left:number;bottom:number;right:number},height:number){
  const width=Math.min(376,w-24)
  const below=h-box.bottom-24,above=box.top-24
  const down=below>=height||below>=above
  const room=Math.max(0,down?below:above)
  const size=Math.min(height,room)
  return {left:Math.max(12,Math.min(w-width-12,(box.left+box.right-width)/2)),
    top:down?box.bottom+12:box.top-12-size,maxHeight:room,width}
}
