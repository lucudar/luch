import { mount } from 'svelte';
import '@fontsource/onest/400.css';
import '@fontsource/onest/500.css';
import '@fontsource/onest/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import './app.css';
import App from './App.svelte';

export default mount(App, { target: document.getElementById('app')! });
