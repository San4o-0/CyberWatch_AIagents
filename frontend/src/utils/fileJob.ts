import type { FileJob } from '../api/types'

const STATE_LABELS: Record<string, string> = {
  known: 'вже відомий',
  uploading: 'надсилається',
  queued: 'аналізується',
  completed: 'готово',
  submitted: 'запускається в ізольованій VM',
  reported: 'готово',
  failed: 'помилка',
  timeout: 'не встиг',
}

function stateText(state: string | null, requested: boolean): string {
  if (!requested) return 'не надсилався'
  return state ? (STATE_LABELS[state] ?? state) : '—'
}

/** One plain-text paragraph about a deep check, for the chat bubble. */
export function deepCheckSummary(job: FileJob): string {
  const lines: string[] = []
  if (job.status === 'running') {
    lines.push('Глибока перевірка триває: сервіси ще аналізують файл, результат оновиться сам.')
  } else if (job.reused) {
    lines.push(
      'Глибоку перевірку завершено. Цей файл уже перевіряли протягом години — показую ту саму перевірку, повторно нікуди не надсилав.',
    )
  } else {
    lines.push('Глибоку перевірку завершено.')
  }

  const { pe, archive, members } = job.static
  if (pe) {
    lines.push(
      `Програма: ${pe.machine ?? 'невідома архітектура'}, ${pe.signed ? 'має цифровий підпис' : 'без цифрового підпису'}${pe.packed ? ', запакована' : ''}.`,
    )
  }
  if (archive) {
    const count = archive.members_total ?? members.length
    lines.push(
      `Архів ${archive.format ?? ''}, файлів: ${count}${archive.encrypted ? ', захищений паролем' : ''}.`,
    )
  }

  // Without a submission the verdict, if any, comes from the hash lookup.
  let virustotal: string
  if (!job.virustotal.requested) {
    virustotal =
      job.virustotal.malicious === null
        ? 'VirusTotal: файл не надсилався, за хешем невідомий'
        : `VirusTotal: файл не надсилався; за хешем шкідливим вважають: ${job.virustotal.malicious}`
  } else {
    virustotal = `VirusTotal: ${stateText(job.virustotal.state, true)}`
    if (job.virustotal.malicious !== null) {
      virustotal += `, шкідливим вважають: ${job.virustotal.malicious}`
    }
  }
  lines.push(`${virustotal}.`)

  // The sandbox is mentioned only when the file actually went there.
  if (job.triage.requested) {
    let triage = `Пісочниця Triage: ${stateText(job.triage.state, true)}`
    if (job.triage.score !== null) triage += `, оцінка ${job.triage.score}/10`
    lines.push(`${triage}.`)
  }
  return lines.join(' ')
}
