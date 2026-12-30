<script setup lang="ts">
import { onMounted, ref } from 'vue'
import api from '@/api'
import { useToastStore } from '@/stores/toast'

interface ManagedAccount {
  id: string
  name: string
  nick: string
  platformText: string
  qq: string
  wxid: string
  online: boolean
  onlineText: string
}
interface ManagedUser {
  username: string
  role: string
  createdAt: number | null
  accountLimit: number
  accountUsed: number
  expiresAt: number | null
  isPermanent: boolean
  remainingText: string
  expired: boolean
  accounts: ManagedAccount[]
}

const toast = useToastStore()
const users = ref<ManagedUser[]>([])
const loading = ref(false)
const busy = ref('')
const addForms = ref<Record<string, { name: string, code: string, platform: string, qq: string }>>({})

function formFor(username: string) {
  if (!addForms.value[username])
    addForms.value[username] = { name: '', code: '', platform: 'qq', qq: '' }
  return addForms.value[username]
}
function fmtTime(ts: number | null) {
  return ts ? new Date(ts).toLocaleString() : '-'
}
async function load() {
  loading.value = true
  try {
    const { data } = await api.get('/api/admin/users')
    if (data.ok)
      users.value = data.data.users
    else
      toast.error(data.error || '加载用户失败')
  }
  catch (e: any) {
    toast.error(e.response?.data?.error || '加载用户失败')
  }
  finally {
    loading.value = false
  }
}
async function adjust(user: ManagedUser, days: number | null) {
  if (user.isPermanent && days !== null && days < 0) {
    if (!window.confirm(`「${user.username}」当前为永久，点击 ${days} 天将改为从现在起 ${Math.abs(days)} 天后到期，确定吗？`))
      return
  }
  busy.value = user.username
  try {
    const { data } = await api.post(`/api/admin/users/${encodeURIComponent(user.username)}/duration`, days === null ? { permanent: true } : { days })
    if (data.ok) {
      users.value = data.data.users
      toast.success('时长已更新')
    }
    else {
      toast.error(data.error || '更新失败')
    }
  }
  catch (e: any) {
    toast.error(e.response?.data?.error || '更新失败')
  }
  finally {
    busy.value = ''
  }
}
async function removeAccount(user: ManagedUser, account: ManagedAccount) {
  if (!window.confirm(`确定删除用户「${user.username}」的${account.platformText}账号「${account.name || account.id}」吗？`))
    return
  busy.value = user.username
  try {
    const { data } = await api.delete(`/api/admin/users/${encodeURIComponent(user.username)}/accounts/${encodeURIComponent(account.id)}`)
    if (data.ok) {
      users.value = data.data.users
      toast.success('账号已删除')
    }
    else {
      toast.error(data.error || '删除失败')
    }
  }
  catch (e: any) {
    toast.error(e.response?.data?.error || '删除失败')
  }
  finally {
    busy.value = ''
  }
}
async function addAccount(user: ManagedUser) {
  const form = formFor(user.username)
  if (!form.code.trim()) {
    toast.warning('请填写登录 Code')
    return
  }
  busy.value = user.username
  try {
    const { data } = await api.post(`/api/admin/users/${encodeURIComponent(user.username)}/accounts`, { ...form })
    if (data.ok) {
      users.value = data.data.users
      form.code = ''
      toast.success('账号已添加')
    }
    else {
      toast.error(data.error || '添加失败')
    }
  }
  catch (e: any) {
    toast.error(e.response?.data?.error || '添加失败')
  }
  finally {
    busy.value = ''
  }
}
onMounted(load)
</script>

<template>
  <div class="space-y-4">
    <div class="flex items-center justify-between">
      <h3 class="text-base font-bold">
        注册用户管理
      </h3>
      <button class="rounded-lg bg-gray-100 px-3 py-1.5 text-sm dark:bg-gray-700" :disabled="loading" @click="load">
        {{ loading ? '刷新中…' : '刷新' }}
      </button>
    </div>
    <p v-if="!users.length && !loading" class="text-sm opacity-70">
      暂无用户
    </p>
    <div v-for="user in users" :key="user.username" class="rounded-lg border border-gray-200 p-3 dark:border-gray-700">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        <span class="font-bold">{{ user.username }}</span>
        <span class="rounded bg-blue-100 px-1.5 py-0.5 text-xs text-blue-800 dark:bg-blue-900 dark:text-blue-200">{{ user.role === 'user' ? '注册用户' : '管理员' }}</span>
        <span>注册时间：{{ fmtTime(user.createdAt) }}</span>
        <span>时长：<b :class="user.expired ? 'text-red-500' : ''">{{ user.remainingText }}</b><template v-if="user.expiresAt">（到期 {{ fmtTime(user.expiresAt) }}）</template></span>
        <span>账号额度：{{ user.accountUsed }}/{{ user.accountLimit }}</span>
      </div>
      <div v-if="user.role === 'user'" class="mt-2 flex flex-wrap gap-1.5">
        <button v-for="d in [1, 7, 30, -1, -7]" :key="d" class="rounded bg-gray-100 px-2 py-1 text-xs dark:bg-gray-700" :disabled="busy === user.username" @click="adjust(user, d)">
          {{ d > 0 ? `+${d}天` : `${d}天` }}
        </button>
        <button class="rounded bg-emerald-100 px-2 py-1 text-xs text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200" :disabled="busy === user.username" @click="adjust(user, null)">
          设为永久
        </button>
      </div>
      <div class="mt-2 space-y-1 text-sm">
        <div v-if="!user.accounts.length" class="opacity-60">
          未绑定农场账号
        </div>
        <div v-for="account in user.accounts" :key="account.id" class="flex flex-wrap items-center gap-2">
          <span class="rounded bg-gray-100 px-1.5 py-0.5 text-xs dark:bg-gray-700">{{ account.platformText }}</span>
          <span>{{ account.name || account.nick || account.id }}</span>
          <span v-if="account.qq" class="opacity-70">QQ {{ account.qq }}</span>
          <span :class="account.online ? 'text-emerald-600' : 'text-red-500'">{{ account.onlineText }}</span>
          <button class="rounded bg-red-100 px-2 py-0.5 text-xs text-red-700 dark:bg-red-900 dark:text-red-200" :disabled="busy === user.username" @click="removeAccount(user, account)">
            删除账号
          </button>
        </div>
      </div>
      <details v-if="user.role === 'user'" class="mt-2 text-sm">
        <summary class="cursor-pointer opacity-80">
          代添加账号（手动填 Code）
        </summary>
        <div class="mt-2 flex flex-wrap gap-2">
          <input v-model="formFor(user.username).name" class="rounded border px-2 py-1 dark:bg-gray-800" placeholder="备注名（可选）">
          <select v-model="formFor(user.username).platform" class="rounded border px-2 py-1 dark:bg-gray-800">
            <option value="qq">
              QQ
            </option>
            <option value="wx">
              微信
            </option>
          </select>
          <input v-model="formFor(user.username).qq" class="rounded border px-2 py-1 dark:bg-gray-800" placeholder="QQ号（可选）">
          <input v-model="formFor(user.username).code" class="min-w-48 flex-1 rounded border px-2 py-1 dark:bg-gray-800" placeholder="登录 Code">
          <button class="rounded bg-blue-600 px-3 py-1 text-white" :disabled="busy === user.username" @click="addAccount(user)">
            添加到该用户
          </button>
        </div>
      </details>
    </div>
  </div>
</template>
