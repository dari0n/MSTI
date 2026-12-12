'use client'

const categories = [
  ['RCE', 'Удалённое выполнение кода'],
  ['CODE_INJECTION', 'Внедрение кода'],
  ['COMMAND_INJECTION', 'Внедрение команд'],
  ['SQL_INJECTION', 'SQL-инъекция'],
  ['XSS', 'Межсайтовый скриптинг'],
  ['CSRF', 'Подделка межсайтового запроса'],
  ['SSRF', 'Подделка серверного запроса'],
  ['PATH_TRAVERSAL', 'Обход пути к файлам'],
  ['AUTHENTICATION_BYPASS', 'Обход аутентификации'],
  ['AUTHORIZATION_BYPASS', 'Обход авторизации'],
  ['PRIVILEGE_ESCALATION', 'Повышение привилегий'],
  ['DESERIALIZATION', 'Небезопасная десериализация'],
  ['XXE', 'Внешние сущности XML'],
  ['MEMORY_CORRUPTION', 'Повреждение памяти'],
  ['DENIAL_OF_SERVICE', 'Отказ в обслуживании'],
  ['INFORMATION_DISCLOSURE', 'Раскрытие информации'],
  ['OPEN_REDIRECT', 'Открытое перенаправление'],
  ['CRYPTOGRAPHY', 'Ошибки криптографии'],
] as const

interface Props {
  value: string[]
  onChange: (value: string[]) => void
}

export function CategoryFilterField({ value, onChange }: Props) {
  function toggle(category: string) {
    onChange(value.includes(category) ? value.filter((item) => item !== category) : [...value, category])
  }

  return <fieldset className="min-w-0">
    <legend className="field-label">Категории уязвимостей</legend>
    <p className="mb-3 text-[11px] leading-5 text-muted-foreground">Пустой список — все категории. Классификация выполняется по CWE и явным формулировкам источника; при выбранных категориях достаточно одного совпадения.</p>
    <div className="grid min-w-0 gap-2 sm:grid-cols-2">
      {categories.map(([category, description]) => <label key={category} className={`flex min-h-11 min-w-0 cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 transition-colors ${value.includes(category) ? 'border-primary/40 bg-primary/10 text-primary' : 'border-input text-muted-foreground hover:bg-secondary'}`}>
        <input type="checkbox" className="mt-0.5 shrink-0 accent-[#8be0aa]" checked={value.includes(category)} onChange={() => toggle(category)} />
        <span className="min-w-0"><span className="mono block break-words text-[10px] font-medium">{category}</span><span className="mt-0.5 block text-[10px] leading-4 text-muted-foreground">{description}</span></span>
      </label>)}
    </div>
  </fieldset>
}
