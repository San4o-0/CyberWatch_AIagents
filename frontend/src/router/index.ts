import { createRouter, createWebHistory } from 'vue-router'

import ChatView from '../views/ChatView.vue'
import HistoryView from '../views/HistoryView.vue'
import LoginView from '../views/LoginView.vue'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'chat', component: ChatView },
    { path: '/history', name: 'history', component: HistoryView },
    { path: '/login', name: 'login', component: LoginView },
  ],
})
