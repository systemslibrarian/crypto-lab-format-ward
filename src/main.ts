import { initUI } from "./ui";
import { mountReidentification } from './reidentification-ui';
import { mountMrChallenge } from './student-challenge';
import { mountSwapOrNotPanel } from './swap-or-not-panel';
import { readingSectionMarkup } from './reading';

function installThemeToggle(): void {
	const root = document.documentElement;
	const button = document.getElementById("theme-toggle") as HTMLButtonElement | null;
	if (!button) {
		return;
	}

	const syncThemeButton = (): void => {
		const isDark = root.getAttribute("data-theme") !== "light";
		button.textContent = isDark ? "🌙" : "☀️";
		button.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
	};

	syncThemeButton();

	button.addEventListener("click", () => {
		const current = root.getAttribute("data-theme") === "light" ? "light" : "dark";
		const next = current === "dark" ? "light" : "dark";
		root.setAttribute("data-theme", next);
		localStorage.setItem("theme", next);
		syncThemeButton();
	});
}

function installChallengeAndReading(): void {
	const main = document.querySelector('main');
	const hero = main?.querySelector('.hero');
	const footer = document.querySelector('footer');
	if (!main || !hero || !footer) throw new Error('The page shell is incomplete.');

	const callout = document.createElement('p');
	callout.className = 'challenge-callout';
	callout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>';
	hero.insertAdjacentElement('afterend', callout);

	const challenge = document.createElement('section');
	challenge.id = 'challenge';
	challenge.setAttribute('aria-label', 'Challenge');
	main.append(challenge);

	const reading = document.createElement('section');
	reading.id = 'lecture-reading';
	reading.className = 'shell lecture-reading';
	reading.setAttribute('aria-labelledby', 'lecture-reading-title');
	reading.innerHTML = readingSectionMarkup();
	footer.before(reading);

	const redirectLegacyChallengeHash = (): void => {
		if (location.hash !== '#attack-challenge' && location.hash !== '#student-adversary') return;
		history.replaceState(null, '', '#challenge');
		challenge.scrollIntoView({ block: 'start' });
	};
	redirectLegacyChallengeHash();
	window.addEventListener('hashchange', redirectLegacyChallengeHash);
}

initUI();
mountReidentification();
mountSwapOrNotPanel();
installChallengeAndReading();
mountMrChallenge();
installThemeToggle();
