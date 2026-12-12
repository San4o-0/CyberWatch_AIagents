import { createRouter, createWebHistory } from 'vue-router'

import { auth } from '../auth'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/',
      name: 'landing',
      component: () => import('../views/LandingView.vue'),
    },
    {
      path: '/chat',
      name: 'chat',
      component: () => import('../views/ChatView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/audit',
      name: 'audit',
      component: () => import('../views/AuditView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/scan',
      alias: '/lab',
      name: 'scan',
      component: () => import('../views/LabView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/engagement',
      name: 'engagement',
      component: () => import('../views/EngagementView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/tips',
      name: 'tips',
      component: () => import('../views/TipsView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/history',
      name: 'history',
      component: () => import('../views/HistoryView.vue'),
      meta: { requiresAuth: true },
    },
    {
      path: '/login',
      name: 'login',
      component: () => import('../views/LoginView.vue'),
    },
  ],
})

router.beforeEach((to) => {
  if (to.meta.requiresAuth && !auth.isAuthenticated.value) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  if (to.name === 'login' && auth.isAuthenticated.value) {
    return { name: 'chat' }
  }
  return true
})

router.afterEach((to) => {
  document.body.classList.toggle('landing-mode', to.name === 'landing')
})
