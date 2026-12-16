/** One wording for the active-scan confirmation, wherever it is asked. */

export const LAB_SCAN_EXPLANATION =
  'ZAP надішле сайту тестові запити: SQL-ін’єкції, XSS, обхід шляхів. Це активна дія — ' +
  'виконуйте її лише для сайту, на який маєте письмовий дозвіл власника. Триває 2–4 хвилини; ' +
  'результат збережеться в історії.'

export const LAB_SCAN_ATTESTATION =
  'Підтверджую, що я власник цього сайту або маю письмовий дозвіл на активне сканування.'

export const POSTURE_CHECK_EXPLANATION =
  'Три read-only запити до сайту: головна сторінка, robots.txt і security.txt. Без атак і без ' +
  'payload-ів; кожен крок записується в журнал.'

export const POSTURE_CHECK_ATTESTATION =
  'Підтверджую, що я власник цього сайту або маю письмовий дозвіл на перевірку.'
