<script setup lang="ts">
import ConsentCard from '../components/ConsentCard.vue'
import ReportCard from '../components/ReportCard.vue'
</script>

<template>
  <section>
    <h1>Перевірка посилання, сайту, пошти чи повідомлення</h1>
    <ReportCard :report="null" />
    <ConsentCard :action="null" />
  </section>
</template>
