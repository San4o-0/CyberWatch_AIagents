<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import * as THREE from 'three'

const stage = ref<HTMLDivElement | null>(null)
const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
let cleanup: (() => void) | null = null

function canUseWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas')
    return Boolean(
      (window.WebGLRenderingContext && canvas.getContext('webgl2')) ||
        canvas.getContext('webgl'),
    )
  } catch {
    return false
  }
}

onMounted(() => {
  const host = stage.value
  if (!host || prefersReducedMotion || !canUseWebGL()) return

  const heroVisual = host.parentElement
  const heroSection = host.closest('.hero') as HTMLElement | null
  const isMobile = window.matchMedia('(max-width: 760px)').matches
  const count = isMobile ? 2400 : 7600

  // Shield silhouette is sampled with rejection; the sphere is only a morph target.
  const shield = [
    [-0.72, 0.7],
    [0.72, 0.7],
    [0.82, 0.27],
    [0.58, -0.35],
    [0, -0.9],
    [-0.58, -0.35],
    [-0.82, 0.27],
  ]

  const pointInShield = (x: number, y: number): boolean => {
    let inside = false
    for (let i = 0, j = shield.length - 1; i < shield.length; j = i++) {
      const [xi, yi] = shield[i]
      const [xj, yj] = shield[j]
      if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) {
        inside = !inside
      }
    }
    return inside
  }

  const basePositions = new Float32Array(count * 3)
  const altPositions = new Float32Array(count * 3)
  const velocities = new Float32Array(count * 3)
  const baseColors: THREE.Color[] = []
  const altColors: THREE.Color[] = []
  const palette = [
    new THREE.Color('#161613'),
    new THREE.Color('#2444b8'),
    new THREE.Color('#d94f2b'),
    new THREE.Color('#2c5a43'),
  ]
  const goldenAngle = Math.PI * (3 - Math.sqrt(5))

  for (let i = 0; i < count; i += 1) {
    const index = i * 3
    let x = 0
    let y = 0
    let guard = 0

    do {
      x = (Math.random() * 2 - 1) * 0.92
      y = (Math.random() * 2 - 1) * 0.96
      guard += 1
    } while (!pointInShield(x, y) && guard < 120)

    const dome = Math.max(0, 1 - Math.hypot(x, y)) * 0.2
    basePositions[index] = x
    basePositions[index + 1] = y
    basePositions[index + 2] = dome + (Math.random() - 0.5) * 0.035

    const phi = Math.acos(1 - (2 * (i + 0.5)) / count)
    const theta = goldenAngle * i
    const radius = 0.79 + (Math.random() - 0.5) * 0.035
    altPositions[index] = radius * Math.sin(phi) * Math.cos(theta)
    altPositions[index + 1] = radius * Math.cos(phi)
    altPositions[index + 2] = radius * Math.sin(phi) * Math.sin(theta)

    const baseRoll = Math.random()
    const baseIndex = baseRoll < 0.55 ? 0 : baseRoll < 0.75 ? 1 : baseRoll < 0.9 ? 2 : 3
    const altRoll = Math.random()
    const altIndex = altRoll < 0.2 ? 0 : altRoll < 0.65 ? 1 : altRoll < 0.85 ? 2 : 3
    baseColors.push(palette[baseIndex])
    altColors.push(palette[altIndex])
  }

  const geometry = new THREE.BufferGeometry()
  geometry.setAttribute(
    'position',
    new THREE.BufferAttribute(basePositions.slice(), 3).setUsage(THREE.DynamicDrawUsage),
  )
  geometry.setAttribute('color', new THREE.BufferAttribute(new Float32Array(count * 3), 3))

  const material = new THREE.PointsMaterial({
    size: isMobile ? 0.03 : 0.02,
    vertexColors: true,
    transparent: true,
    opacity: 0.94,
    depthWrite: false,
    sizeAttenuation: true,
  })

  const points = new THREE.Points(geometry, material)
  points.frustumCulled = false

  const outlineGeometry = new THREE.BufferGeometry().setFromPoints(
    shield.map(([x, y]) => new THREE.Vector3(x, y, 0.09)),
  )
  const outlineMaterial = new THREE.LineBasicMaterial({
    color: 0xd94f2b,
    transparent: true,
    opacity: 0.32,
  })
  const outline = new THREE.LineLoop(outlineGeometry, outlineMaterial)

  const group = new THREE.Group()
  group.add(points)
  group.add(outline)

  const scene = new THREE.Scene()
  scene.add(group)

  const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 100)
  camera.position.set(0, 0, 3.8)

  const renderer = new THREE.WebGLRenderer({
    antialias: true,
    alpha: true,
    powerPreference: 'high-performance',
  })
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
  renderer.setClearColor(0x000000, 0)
  renderer.outputColorSpace = THREE.SRGBColorSpace
  renderer.domElement.setAttribute('aria-hidden', 'true')
  renderer.domElement.style.display = 'block'
  renderer.domElement.style.width = '100%'
  renderer.domElement.style.height = '100%'
  host.appendChild(renderer.domElement)
  heroVisual?.classList.add('is-3d')

  const pointer = new THREE.Vector2(0, 0)
  const worldMouse = new THREE.Vector3()
  const localMouse = new THREE.Vector3()
  const tempColor = new THREE.Color()
  const explodeState = { value: 0 }
  const clock = new THREE.Clock()

  let pointerActive = false
  let morph = 0
  let morphTarget = 0
  let lastMorph = -1
  let visible = true
  let disposed = false
  let frameID: number | null = null

  const resize = (): void => {
    const bounds = host.getBoundingClientRect()
    const width = Math.max(1, Math.round(bounds.width))
    const height = Math.max(1, Math.round(bounds.height))
    renderer.setSize(width, height, false)
    camera.aspect = width / height
    camera.updateProjectionMatrix()
  }

  resize()
  const resizeObserver = new ResizeObserver(resize)
  resizeObserver.observe(host)

  const updateColors = (): void => {
    if (Math.abs(morph - lastMorph) < 0.008 && lastMorph >= 0) return
    lastMorph = morph
    const colorAttribute = geometry.attributes.color as THREE.BufferAttribute
    for (let i = 0; i < count; i += 1) {
      tempColor.copy(baseColors[i]).lerp(altColors[i], morph)
      colorAttribute.setXYZ(i, tempColor.r, tempColor.g, tempColor.b)
    }
    colorAttribute.needsUpdate = true
    outlineMaterial.opacity = 0.32 * (1 - morph)
  }

  updateColors()

  const updatePointer = (event: PointerEvent): void => {
    const bounds = host.getBoundingClientRect()
    pointer.x = ((event.clientX - bounds.left) / bounds.width) * 2 - 1
    pointer.y = -((event.clientY - bounds.top) / bounds.height) * 2 + 1
    pointerActive = true
  }

  const onPointerLeave = (): void => {
    pointerActive = false
  }

  const onPointerDown = (event: PointerEvent): void => {
    updatePointer(event)
  }

  const onStageClick = (): void => {
    explodeState.value = 1
  }

  const onScroll = (): void => {
    if (!heroSection) return
    const bounds = heroSection.getBoundingClientRect()
    morphTarget = Math.min(1, Math.max(0, -bounds.top / Math.max(1, bounds.height)))
  }

  host.addEventListener('pointermove', updatePointer, { passive: true })
  host.addEventListener('pointerdown', onPointerDown, { passive: true })
  host.addEventListener('pointerleave', onPointerLeave, { passive: true })
  host.addEventListener('click', onStageClick)
  window.addEventListener('scroll', onScroll, { passive: true })
  onScroll()

  const loop = (): void => {
    frameID = null
    if (disposed || !visible || document.hidden) return

    const time = clock.getElapsedTime()
    morph += (morphTarget - morph) * 0.06
    updateColors()
    explodeState.value *= 0.965

    group.rotation.y += ((pointerActive ? pointer.x : 0) * 0.2 - group.rotation.y) * 0.055
    group.rotation.x += ((pointerActive ? pointer.y : 0) * 0.13 - group.rotation.x) * 0.055
    group.position.y = Math.sin(time * 0.55) * 0.018
    group.updateMatrixWorld()

    if (pointerActive) {
      const verticalFOV = THREE.MathUtils.degToRad(camera.fov)
      const visibleHeight = 2 * Math.tan(verticalFOV / 2) * camera.position.z
      const visibleWidth = visibleHeight * camera.aspect
      worldMouse.set((pointer.x * visibleWidth) / 2, (pointer.y * visibleHeight) / 2, 0)
      localMouse.copy(worldMouse)
      group.worldToLocal(localMouse)
    }

    const positions = geometry.attributes.position.array as Float32Array
    const spring = 0.034
    const damping = 0.9
    const radius = 0.33
    const repulsion = 0.013
    const explosion = explodeState.value

    for (let i = 0; i < count; i += 1) {
      const index = i * 3
      const targetX = basePositions[index] * (1 - morph) + altPositions[index] * morph
      const targetY = basePositions[index + 1] * (1 - morph) + altPositions[index + 1] * morph
      const targetZ = basePositions[index + 2] * (1 - morph) + altPositions[index + 2] * morph

      let velocityX = velocities[index]
      let velocityY = velocities[index + 1]
      let velocityZ = velocities[index + 2]

      velocityX += (targetX - positions[index]) * spring
      velocityY += (targetY - positions[index + 1]) * spring
      velocityZ += (targetZ - positions[index + 2]) * spring

      if (pointerActive) {
        const dx = positions[index] - localMouse.x
        const dy = positions[index + 1] - localMouse.y
        const distanceSquared = dx * dx + dy * dy
        if (distanceSquared < radius * radius) {
          const distance = Math.sqrt(distanceSquared) || 0.001
          const force = (1 - distance / radius) * repulsion
          velocityX += (dx / distance) * force
          velocityY += (dy / distance) * force
          velocityZ += (Math.random() - 0.5) * force * 0.45
        }
      }

      if (explosion > 0.001) {
        const distance =
          Math.hypot(positions[index], positions[index + 1], positions[index + 2]) || 0.001
        velocityX += (positions[index] / distance) * explosion * 0.02
        velocityY += (positions[index + 1] / distance) * explosion * 0.02
        velocityZ += (positions[index + 2] / distance) * explosion * 0.02
      }

      velocityX *= damping
      velocityY *= damping
      velocityZ *= damping

      positions[index] += velocityX
      positions[index + 1] += velocityY
      positions[index + 2] += velocityZ

      velocities[index] = velocityX
      velocities[index + 1] = velocityY
      velocities[index + 2] = velocityZ
    }

    ;(geometry.attributes.position as THREE.BufferAttribute).needsUpdate = true
    renderer.render(scene, camera)
    frameID = window.requestAnimationFrame(loop)
  }

  const startLoop = (): void => {
    if (frameID === null && visible && !document.hidden && !disposed) {
      frameID = window.requestAnimationFrame(loop)
    }
  }

  const intersectionObserver = new IntersectionObserver(
    (entries) => {
      const entry = entries[0]
      if (!entry) return
      visible = entry.isIntersecting
      if (visible) startLoop()
    },
    { threshold: 0.02 },
  )
  intersectionObserver.observe(host)

  const onVisibilityChange = (): void => {
    if (!document.hidden) startLoop()
  }
  document.addEventListener('visibilitychange', onVisibilityChange)

  const onContextLost = (event: Event): void => {
    event.preventDefault()
    visible = false
    if (frameID !== null) window.cancelAnimationFrame(frameID)
    heroVisual?.classList.remove('is-3d')
  }
  renderer.domElement.addEventListener('webglcontextlost', onContextLost)

  startLoop()

  cleanup = () => {
    disposed = true
    if (frameID !== null) window.cancelAnimationFrame(frameID)
    intersectionObserver.disconnect()
    resizeObserver.disconnect()
    host.removeEventListener('pointermove', updatePointer)
    host.removeEventListener('pointerdown', onPointerDown)
    host.removeEventListener('pointerleave', onPointerLeave)
    host.removeEventListener('click', onStageClick)
    window.removeEventListener('scroll', onScroll)
    document.removeEventListener('visibilitychange', onVisibilityChange)
    renderer.domElement.removeEventListener('webglcontextlost', onContextLost)
    geometry.dispose()
    material.dispose()
    outlineGeometry.dispose()
    outlineMaterial.dispose()
    renderer.dispose()
    renderer.domElement.remove()
    heroVisual?.classList.remove('is-3d')
  }
})

onBeforeUnmount(() => {
  cleanup?.()
  cleanup = null
})
</script>

<template>
  <div ref="stage" class="three-stage" aria-hidden="true"></div>
</template>
