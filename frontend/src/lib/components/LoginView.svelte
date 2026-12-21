<script lang="ts">
  import { getLocale, LOCALES, setLocale, t } from '../i18n.svelte';

  interface Props {
    theme: 'dark' | 'light';
    onToggleTheme: () => void;
    onLogin: (username: string, password: string, rememberMe: boolean) => Promise<void>;
  }

  let { theme, onToggleTheme, onLogin }: Props = $props();

  let username = $state('admin');
  let password = $state('');
  let rememberMe = $state(true);
  let submitting = $state(false);
  let errorMsg = $state<string | null>(null);

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = null;
    submitting = true;
    try {
      await onLogin(username.trim(), password, rememberMe);
      password = '';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : t('login.failed');
    } finally {
      submitting = false;
    }
  }
</script>

<div class="login-shell">
  <div class="login-controls">
    <div class="lang-switch" role="group" aria-label={t('toolbar.langAria')}>
      {#each LOCALES as loc (loc)}
        <button
          type="button"
          class={['lang-btn', { active: getLocale() === loc }]}
          onclick={() => setLocale(loc)}
        >
          {loc.toUpperCase()}
        </button>
      {/each}
    </div>
    <button type="button" class="btn btn-secondary btn-pill" onclick={onToggleTheme}>
      {theme === 'dark' ? t('toolbar.themeLightFull') : t('toolbar.themeDarkFull')}
    </button>
  </div>

  <section class="card login-card" aria-label={t('login.aria')}>
    <div class="login-brand">
      <img src="/favicon.svg" alt="Compagnon UniFi" width="54" height="54" />
      <div>
        <h1>Compagnon <span class="accent">UniFi</span></h1>
        <div class="sub">{t('brand.tagline')}</div>
      </div>
    </div>

    {#if errorMsg}
      <div class="item-card critical" role="alert" style="margin-bottom: 0.9rem;">
        {errorMsg}
      </div>
    {/if}

    <form class="login-form" onsubmit={handleSubmit}>
      <label>
        {t('login.username')}
        <input
          type="text"
          autocomplete="username"
          maxlength={128}
          required
          bind:value={username}
        />
      </label>

      <label>
        {t('login.password')}
        <input
          type="password"
          autocomplete="current-password"
          maxlength={128}
          required
          bind:value={password}
        />
      </label>

      <label class="remember-row">
        <input type="checkbox" bind:checked={rememberMe} />
        <span>{t('login.rememberMe')}</span>
      </label>

      <button type="submit" class="btn" disabled={submitting} style="width: 100%; padding: 0.65rem;">
        {submitting ? t('login.submitting') : t('login.submit')}
      </button>
    </form>
  </section>
</div>

<style>
  .login-shell {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 1.5rem;
    position: relative;
  }
  .login-controls {
    position: absolute;
    top: 1.15rem;
    right: 1.25rem;
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }
  .login-card {
    width: 100%;
    max-width: 420px;
    padding: 1.65rem;
  }
  .login-brand {
    display: flex;
    align-items: center;
    gap: 0.85rem;
    margin-bottom: 1.25rem;
  }
  .login-brand img {
    border-radius: 14px;
    flex-shrink: 0;
  }
  .login-brand h1 {
    margin: 0;
    font-size: 1.4rem;
  }
  .accent {
    color: var(--accent);
  }
  .login-form {
    display: grid;
    gap: 0.9rem;
  }
  .login-form label {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    font-size: 0.84rem;
    font-weight: 500;
  }
  .login-form label.remember-row {
    flex-direction: row;
    align-items: center;
    gap: 0.5rem;
    font-weight: 400;
    color: var(--muted);
    cursor: pointer;
  }
  .remember-row input {
    width: auto;
    margin: 0;
  }
</style>
