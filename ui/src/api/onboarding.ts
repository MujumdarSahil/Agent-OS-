// src/api/onboarding.ts — 5.7b: first-run checklist progress, saved per user (GET/PUT /api/v2/me/onboarding)
import { api } from './client'

export interface OnboardingStep {
  id: 'connect_model' | 'demo_flow' | 'install_pack' | 'setup_approvals'
  title: string
  detail: string
  path: string
  done: boolean     // ticked by the user, or already true on this server (auto)
  ticked: boolean
  auto: boolean
}

export interface OnboardingState {
  steps: OnboardingStep[]
  completed: number
  total: number
  dismissed: boolean
  persisted: boolean // false for the legacy local token (no user account to save progress for)
}

export async function getOnboarding(): Promise<OnboardingState> {
  return (await api.get<OnboardingState>('/v2/me/onboarding')).data
}

export async function saveOnboarding(update: { done?: string[]; dismissed?: boolean }): Promise<OnboardingState> {
  return (await api.put<OnboardingState>('/v2/me/onboarding', update)).data
}
