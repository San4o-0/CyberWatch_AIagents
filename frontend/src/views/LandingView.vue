<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { auth } from '../auth'
import ParticleShield from '../components/ParticleShield.vue'

const root = ref<HTMLElement | null>(null)
const menuOpen = ref(false)
const isAuthenticated = auth.isAuthenticated
const appEntry = computed(() => (isAuthenticated.value ? '/chat' : '/login'))
const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches

let revealObserver: IntersectionObserver | null = null
let escapeHandler: ((event: KeyboardEvent) => void) | null = null

function scrollTo(id: string): void {
  menuOpen.value = false
  document.getElementById(id)?.scrollIntoView({
    behavior: prefersReducedMotion ? 'auto' : 'smooth',
    block: 'start',
  })
}

function toggleMenu(): void {
  menuOpen.value = !menuOpen.value
}

function closeMenu(): void {
  menuOpen.value = false
}

onMounted(() => {
  document.body.classList.add('landing-mode')
  const element = root.value

  if (prefersReducedMotion) {
    element?.querySelectorAll('.reveal').forEach((item) => item.classList.add('is-visible'))
  } else if (element) {
    revealObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return
          entry.target.classList.add('is-visible')
          revealObserver?.unobserve(entry.target)
        })
      },
      { rootMargin: '0px 0px -8% 0px', threshold: 0.08 },
    )
    element.querySelectorAll('.reveal').forEach((item) => revealObserver?.observe(item))
  }

  element?.querySelectorAll<HTMLElement>('[data-count]').forEach((counter) => {
    const target = Number(counter.dataset.count) || 0
    if (prefersReducedMotion) {
      counter.textContent = String(target)
      return
    }
    const started = performance.now()
    const duration = 1400
    const tick = (now: number): void => {
      const progress = Math.min(1, (now - started) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      counter.textContent = String(Math.round(target * eased))
      if (progress < 1) window.requestAnimationFrame(tick)
    }
    counter.textContent = '0'
    window.requestAnimationFrame(tick)
  })

  escapeHandler = (event: KeyboardEvent): void => {
    if (event.key === 'Escape') closeMenu()
  }
  window.addEventListener('keydown', escapeHandler)
})

onBeforeUnmount(() => {
  document.body.classList.remove('landing-mode')
  revealObserver?.disconnect()
  if (escapeHandler) window.removeEventListener('keydown', escapeHandler)
})
</script>

<template>
  <div ref="root" class="landing-root">
    <div class="paper-grain" aria-hidden="true"></div>

    <header class="site-header">
      <RouterLink class="brand" to="/" aria-label="CyberWatch — на головну">
        <span class="brand-mark" aria-hidden="true">
          <span></span><span></span><span></span><span></span>
        </span>
        <span class="brand-word">Cyber<em>Watch</em></span>
        <span class="brand-meta">SIGNAL / 01</span>
      </RouterLink>

      <nav class="site-nav" aria-label="Головна навігація">
        <a href="#product" @click.prevent="scrollTo('product')">Продукт</a>
        <a href="#demo" @click.prevent="scrollTo('demo')">Живий звіт</a>
        <a href="#method" @click.prevent="scrollTo('method')">Метод</a>
        <RouterLink to="/tips">Гігієна</RouterLink>
      </nav>

      <div class="header-actions">
        <RouterLink v-if="!isAuthenticated" class="header-login" to="/login">Увійти</RouterLink>
        <RouterLink v-else class="header-login" to="/history">Історія</RouterLink>
        <RouterLink class="button button--small" :to="appEntry">
          {{ isAuthenticated ? 'Відкрити застосунок' : 'Перевірити зараз' }}
          <span aria-hidden="true">→</span>
        </RouterLink>
        <button
          class="menu-toggle"
          type="button"
          :aria-expanded="menuOpen"
          aria-controls="mobile-menu"
          @click="toggleMenu"
        >
          <span></span><span></span>
          <span class="sr-only">Відкрити меню</span>
        </button>
      </div>
    </header>

    <div id="mobile-menu" class="mobile-menu" :hidden="!menuOpen">
      <a href="#product" @click.prevent="scrollTo('product')">Продукт</a>
      <a href="#demo" @click.prevent="scrollTo('demo')">Живий звіт</a>
      <a href="#method" @click.prevent="scrollTo('method')">Метод</a>
      <RouterLink to="/tips" @click="closeMenu">Гігієна</RouterLink>
      <RouterLink v-if="!isAuthenticated" to="/login" @click="closeMenu">Увійти</RouterLink>
      <RouterLink v-else to="/history" @click="closeMenu">Історія</RouterLink>
      <RouterLink class="button" :to="appEntry" @click="closeMenu">
        {{ isAuthenticated ? 'Відкрити застосунок' : 'Перевірити зараз' }}
      </RouterLink>
    </div>

    <main class="landing-main">
      <section id="product" class="hero">
        <div class="hero-grid">
          <div class="hero-copy">
            <p class="kicker">
              <span class="kicker-dot" aria-hidden="true"></span>
              Оперативна перевірка цифрового сліду
            </p>
            <h1 class="hero-title">Кожне посилання має <em>досьє.</em></h1>
            <p class="hero-lede">
              CyberWatch за 40 секунд збирає репутацію домену, вік HTTPS-сертифіката,
              сліди у витоках і активні вразливості — в один звіт, який можна
              прочитати без перекладача.
            </p>
            <div class="hero-actions">
              <RouterLink class="button" :to="appEntry">
                Почати безкоштовну перевірку <span aria-hidden="true">→</span>
              </RouterLink>
              <a class="button button--ghost" href="#demo" @click.prevent="scrollTo('demo')">
                Подивитися демо-звіт
              </a>
            </div>
            <dl class="hero-stats">
              <div>
                <dt>Середня перевірка</dt>
                <dd><span data-count="40">40</span><small>с</small></dd>
              </div>
              <div>
                <dt>Джерел сигналів</dt>
                <dd><span data-count="6">6</span></dd>
              </div>
              <div>
                <dt>Паролів у нас</dt>
                <dd><span data-count="0">0</span></dd>
              </div>
            </dl>
          </div>

          <div class="hero-visual" aria-hidden="true">
            <ParticleShield />
            <div class="visual-fallback">
              <svg viewBox="0 0 420 520" role="presentation">
                <path
                  d="M210 24 382 92v138c0 118-72 204-172 258C110 434 38 348 38 230V92L210 24Z"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1"
                />
                <path
                  d="M210 74 334 124v106c0 86-51 151-124 198-73-47-124-112-124-198V124L210 74Z"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1"
                  stroke-dasharray="3 7"
                />
                <circle cx="210" cy="238" r="72" fill="none" stroke="currentColor" />
                <circle cx="210" cy="238" r="44" fill="none" stroke="currentColor" stroke-dasharray="2 6" />
                <path d="M210 166v144M138 238h144" stroke="currentColor" stroke-width="1" />
              </svg>
            </div>
            <span class="visual-index">FIG. 01</span>
            <span class="visual-note visual-note--a">PARTICLE FIELD<br />POINTER → REPULSION</span>
            <span class="visual-note visual-note--b">CLICK → RESET<br />SCROLL → MORPH</span>
            <span class="visual-caption">
              <span class="pulse-dot" aria-hidden="true"></span>
              частинки реагують на курсор
            </span>
          </div>
        </div>

        <div class="hero-foot">
          <div class="source-marquee" aria-label="Джерела перевірки">
            <div class="marquee-track">
              <span>VIRUSTOTAL</span><span>URLSCAN</span><span>RDAP</span><span>DNS / TLS</span
              ><span>HIBP</span><span>XPOSEDORNOT</span><span>ZAP</span
              ><span>CONSENT FIRST</span><span>VIRUSTOTAL</span><span>URLSCAN</span
              ><span>RDAP</span><span>DNS / TLS</span><span>HIBP</span
              ><span>XPOSEDORNOT</span><span>ZAP</span><span>CONSENT FIRST</span>
            </div>
          </div>
        </div>
      </section>

      <section id="demo" class="section demo-section">
        <div class="section-head reveal">
          <p class="section-kicker">02 / Живий звіт</p>
          <h2>Не скріншот. <em>Справжня логіка.</em></h2>
          <p class="section-lede">
            Ось як виглядає перевірка підозрілого банківського домену. Дані
            демонстраційні, ваги ризику — ті самі, що працюють у продукті.
          </p>
        </div>

        <article class="report reveal" aria-label="Демонстраційний звіт перевірки">
          <header class="report-header">
            <div>
              <p class="mono-label">TARGET / URL</p>
              <h3 class="report-target">https://privat-bank24.com/login</h3>
              <div class="report-tags">
                <span class="tag tag--danger">HIGH RISK</span>
                <span class="tag">3 дні з реєстрації</span>
                <span class="tag">7 / 94 рушіїв</span>
                <span class="tag">Немає DMARC</span>
              </div>
            </div>
            <div class="risk-stamp" aria-label="Ризик 87 зі 100">
              <span class="risk-stamp__value">87</span>
              <span class="risk-stamp__label">/ 100</span>
              <span class="risk-stamp__caption">ВИСОКИЙ РИЗИК</span>
            </div>
          </header>

          <p class="report-verdict">
            <strong>Не переходьте.</strong> Домен не належить банку, сертифікат
            видано два дні тому, а пошта вже фігурує у витоку з паролями.
          </p>

          <div class="report-grid">
            <div class="report-table-wrap">
              <table class="data-table">
                <caption class="sr-only">Сигнали ризику для демонстраційного домену</caption>
                <thead>
                  <tr>
                    <th scope="col">Сигнал</th>
                    <th scope="col">Значення</th>
                    <th scope="col">Джерело</th>
                    <th scope="col" class="num">Внесок</th>
                  </tr>
                </thead>
                <tbody>
                  <tr><th scope="row">Вік домену</th><td>3 дні</td><td class="mono">RDAP</td><td class="num">+28</td></tr>
                  <tr><th scope="row">Схожість на бренд</th><td>ПриватБанк · 1 символ</td><td class="mono">lookalike</td><td class="num">+24</td></tr>
                  <tr><th scope="row">HTTPS-сертифікат</th><td>2 дні</td><td class="mono">TLS</td><td class="num">+14</td></tr>
                  <tr><th scope="row">Витоки пошти</th><td>2 витоки · 1 з паролем</td><td class="mono">XposedOrNot</td><td class="num">+12</td></tr>
                  <tr><th scope="row">Поштова політика</th><td>DMARC відсутній</td><td class="mono">DNS</td><td class="num">+9</td></tr>
                </tbody>
              </table>
            </div>

            <aside class="report-aside">
              <p class="mono-label">ЩО РОБИТИ</p>
              <ol class="action-list">
                <li>Не вводьте пароль, код з SMS або дані картки.</li>
                <li>Відкрийте банківський застосунок і перевірте повідомлення там.</li>
                <li>Повідомте про домен близьким і в CERT-UA.</li>
              </ol>
              <div class="source-line">
                <span>Відповіли:</span>
                <span>RDAP</span><span>TLS</span><span>VirusTotal</span><span>XposedOrNot</span>
              </div>
              <RouterLink class="button button--block" :to="appEntry">
                Перевірити свій URL <span aria-hidden="true">→</span>
              </RouterLink>
              <p class="micro-note">Демо-дані. Не використовуйте цей домен для реальних входів.</p>
            </aside>
          </div>
        </article>
      </section>

      <section class="section why-section">
        <div class="split">
          <div class="split-lead reveal">
            <p class="section-kicker">03 / Чому це важливо</p>
            <h2>Фішинг не виглядає як фішинг. <em>Він виглядає як звичайний вівторок.</em></h2>
          </div>
          <div class="split-copy reveal">
            <p class="drop-cap">
              Шахраї не зламують банк. Вони зламують вашу звичку довіряти знайомому
              вигляду: логотип, знайомий шрифт, «терміново оновіть дані». Один
              повторно використаний пароль перетворює один витік на ланцюг входів.
            </p>
            <p>
              CyberWatch не обіцяє «повну безпеку». Він дає те, чого бракує в момент
              натискання: факти, джерело кожного факту і зрозумілу наступну дію.
            </p>
            <blockquote class="pull-quote">
              «Безпека — це не відсутність ризику. Це швидкість, з якою ви його
              бачите.»
            </blockquote>
          </div>
        </div>
        <div class="why-strip reveal">
          <div class="why-strip__item">
            <span class="why-number">01</span>
            <strong>Один пароль — три сайти</strong>
            <p>Повторне використання пароля робить один витік входом у кілька акаунтів.</p>
          </div>
          <div class="why-strip__item">
            <span class="why-number">02</span>
            <strong>Домен живе 3 дні</strong>
            <p>Шахрайські сайти часто молодші за вашу чашку кави. RDAP це показує.</p>
          </div>
          <div class="why-strip__item">
            <span class="why-number">03</span>
            <strong>Код рахує, ШІ пояснює</strong>
            <p>Модель не може змінити рівень ризику або вигадати джерело.</p>
          </div>
        </div>
      </section>

      <section id="method" class="section method-section">
        <div class="section-head reveal">
          <p class="section-kicker">04 / Метод</p>
          <h2>Чотири кроки від «а це безпечно?» <em>до рішення.</em></h2>
        </div>
        <div class="method-grid">
          <ol class="timeline reveal">
            <li>
              <span class="timeline-num">01</span>
              <div>
                <h3>Киньте сигнал</h3>
                <p>Посилання, домен, адресу пошти або текст SMS. Одне поле, без анкет.</p>
              </div>
            </li>
            <li>
              <span class="timeline-num">02</span>
              <div>
                <h3>Ми збираємо факти</h3>
                <p>VirusTotal, URLScan, RDAP, DNS/TLS, HIBP або XposedOrNot. Кожен сигнал має джерело.</p>
              </div>
            </li>
            <li>
              <span class="timeline-num">03</span>
              <div>
                <h3>Код зважує ризик</h3>
                <p>Вага сигналів фіксована. ШІ лише перекладає факти людською мовою.</p>
              </div>
            </li>
            <li>
              <span class="timeline-num">04</span>
              <div>
                <h3>Ви отримуєте дію</h3>
                <p>Три конкретні кроки, PDF для родини або команди, історія перевірок.</p>
              </div>
            </li>
          </ol>
          <aside class="method-card reveal">
            <p class="mono-label">OUTPUT / 87</p>
            <div class="mini-gauge" aria-hidden="true"><span></span></div>
            <h3>Високий ризик</h3>
            <p>5 сигналів · 4 джерела відповіли · 1 джерело недоступне</p>
            <div class="status-row">
              <span class="status status--danger">HIGH</span>
              <span class="status">PARTIAL</span>
            </div>
            <p class="micro-note">
              Якщо джерело не відповіло, звіт чесно показує «partial», а не
              вдає повноту.
            </p>
          </aside>
        </div>
      </section>

      <section class="section coverage-section">
        <div class="section-head reveal">
          <p class="section-kicker">05 / Покриття</p>
          <h2>Що саме перевіряється — <em>без магії.</em></h2>
        </div>
        <div class="coverage-table reveal">
          <div class="coverage-row coverage-row--head">
            <span>Поверхня</span><span>Сигнали</span><span>Джерела</span><span>Межа</span>
          </div>
          <div class="coverage-row">
            <strong>URL і домен</strong>
            <span>Репутація, вік, редиректи, lookalike, TLS, SPF/DMARC</span>
            <span class="mono">VirusTotal · URLScan · RDAP · DNS</span>
            <span>Пасивно, без відкриття сторінки</span>
          </div>
          <div class="coverage-row">
            <strong>Пошта</strong>
            <span>Витоки, дати, типи даних, паролі у витоку</span>
            <span class="mono">HIBP · XposedOrNot</span>
            <span>Адреса маскується</span>
          </div>
          <div class="coverage-row">
            <strong>Повідомлення</strong>
            <span>Посилання, тиск, терміновість, цитати</span>
            <span class="mono">локальні евристики + URL</span>
            <span>Без автоматичних відповідей</span>
          </div>
          <div class="coverage-row">
            <strong>Активні вразливості</strong>
            <span>SQLi, XSS, CORS, заголовки</span>
            <span class="mono">ZAP</span>
            <span>Лише свій стенд і лише за згодою</span>
          </div>
          <div class="coverage-row">
            <strong>Приватність</strong>
            <span>Маска пошти, HMAC, відсутність повної адреси в моделі</span>
            <span class="mono">код продукту</span>
            <span>Паролі не приймаються</span>
          </div>
        </div>
      </section>

      <section class="section risk-section">
        <div class="risk-grid">
          <div class="risk-copy reveal">
            <p class="section-kicker">06 / Контроль ризику</p>
            <h2>Ризик — це не магія. <em>Це арифметика, яку видно.</em></h2>
            <p>
              Кожен сигнал має вагу й джерело. Код фіксує підсумок, а модель лише
              пояснює, чому саме цей набір фактів важливий. Якщо джерело мовчить —
              ви бачите це в звіті.
            </p>
            <ul class="check-list">
              <li>Активний скан — лише після явної згоди.</li>
              <li>Ліміт 20 перевірок на годину для одного акаунта.</li>
              <li>Окремі ліміти для lab-сканів і зовнішніх API.</li>
              <li>Повна пошта не потрапляє в модель, логи чи БД.</li>
            </ul>
          </div>
          <div class="risk-panel reveal">
            <div class="gauge" style="--value: 87">
              <div class="gauge__inner">
                <span class="gauge__value">87</span>
                <span class="gauge__label">РИЗИК</span>
              </div>
            </div>
            <div class="risk-legend">
              <div><span class="dot dot--low"></span><strong>0–29</strong> низький</div>
              <div><span class="dot dot--mid"></span><strong>30–69</strong> середній</div>
              <div><span class="dot dot--high"></span><strong>70–100</strong> високий</div>
            </div>
            <p class="micro-note">
              Шкала демонстраційна. У продукті ваги сигналів фіксовані в коді й
              покриті тестами.
            </p>
          </div>
        </div>
      </section>

      <section class="section hygiene-teaser">
        <div class="hygiene-teaser__head reveal">
          <p class="section-kicker">07 / Гігієна</p>
          <h2>Мінімальна гігієна, яка робить фішинг <em>дорожчим.</em></h2>
          <RouterLink class="button button--ghost" to="/tips">Відкрити всі поради →</RouterLink>
        </div>
        <div class="hygiene-rules reveal">
          <div><span>01</span><strong>Унікальний пароль</strong><p>Один сайт — один пароль. Менеджер паролів замість пам'яті.</p></div>
          <div><span>02</span><strong>2FA або passkey</strong><p>Для пошти, банків і соцмереж. Краще застосунок, ніж SMS.</p></div>
          <div><span>03</span><strong>Перевірка адреси</strong><p>Домен, а не логотип. Одна зайва літера — інший сайт.</p></div>
          <div><span>04</span><strong>Коди — нікому</strong><p>Одноразовий код не диктують «підтримці» й не надсилають у чат.</p></div>
        </div>
      </section>

      <section class="trust-section">
        <div class="trust-head reveal">
          <p class="section-kicker">08 / Довіра</p>
          <h2>Дані, які ми <em>не беремо.</em></h2>
        </div>
        <div class="trust-grid reveal">
          <div>
            <span class="trust-index">01</span>
            <h3>Паролі</h3>
            <p>CyberWatch не приймає, не хешує й не передає паролі. Перевірка пароля — поза продуктом.</p>
          </div>
          <div>
            <span class="trust-index">02</span>
            <h3>Повна пошта</h3>
            <p>У БД — маска й HMAC. Повна адреса не потрапляє в модель, логи або звіт.</p>
          </div>
          <div>
            <span class="trust-index">03</span>
            <h3>Дії без згоди</h3>
            <p>Активний скан і публічне сканування URLScan запускаються лише після підтвердження.</p>
          </div>
          <div>
            <span class="trust-index">04</span>
            <h3>Фальшива впевненість</h3>
            <p>Якщо джерело недоступне, звіт каже «partial». Відсутність сигналу — не гарантія безпеки.</p>
          </div>
        </div>
        <div class="trust-sources reveal">
          <span>Джерела для подальшого читання:</span>
          <a href="https://cert.gov.ua/" target="_blank" rel="noopener noreferrer">CERT-UA ↗</a>
          <a href="https://www.cisa.gov/secure-our-world" target="_blank" rel="noopener noreferrer">CISA ↗</a>
          <a href="https://www.ncsc.gov.uk/collection/phishing-scams" target="_blank" rel="noopener noreferrer">NCSC ↗</a>
          <a href="https://www.nist.gov/cyberframework" target="_blank" rel="noopener noreferrer">NIST ↗</a>
        </div>
      </section>

      <section class="cta-section">
        <p class="section-kicker reveal">09 / Наступний крок</p>
        <h2 class="reveal">
          Наступне посилання може бути пасткою.<br />
          <em>Перевірте його до того, як воно спрацює.</em>
        </h2>
        <div class="cta-actions reveal">
          <RouterLink class="button" :to="appEntry">
            Перевірити зараз <span aria-hidden="true">→</span>
          </RouterLink>
          <RouterLink class="button button--ghost" :to="isAuthenticated ? '/history' : '/login'">
            {{ isAuthenticated ? 'Історія перевірок' : 'Увійти в кабінет' }}
          </RouterLink>
        </div>
        <p class="cta-note reveal">Безкоштовно. Без підписок. Без пароля. Без обіцянок «100% безпеки».</p>
      </section>
    </main>

    <footer class="site-footer">
      <div class="footer-brand">
        <span class="brand-mark" aria-hidden="true"><span></span><span></span><span></span><span></span></span>
        <strong>CyberWatch</strong>
        <p>Перевірка цифрового сліду без зайвих слів.</p>
      </div>
      <nav class="footer-nav" aria-label="Футер">
        <a href="#product" @click.prevent="scrollTo('product')">Продукт</a>
        <a href="#demo" @click.prevent="scrollTo('demo')">Живий звіт</a>
        <RouterLink to="/scan">Сканер</RouterLink>
        <RouterLink to="/tips">Гігієна</RouterLink>
        <RouterLink :to="appEntry">Застосунок</RouterLink>
      </nav>
      <div class="footer-meta">
        <span>© 2026 CyberWatch</span>
        <span>Демо-прототип. Не є гарантією повної безпеки.</span>
      </div>
    </footer>
  </div>
</template>

<style scoped src="../styles/landing.css"></style>
