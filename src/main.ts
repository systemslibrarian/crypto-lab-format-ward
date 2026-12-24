import { initUI } from "./ui";
import { mountReidentification } from './reidentification-ui';
import { mountMrChallenge } from './student-challenge';
import { mountSwapOrNotPanel } from './swap-or-not-panel';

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

function installChallenge(): void {
	const main = document.querySelector('main');
	const hero = main?.querySelector('.hero');
	if (!main || !hero) throw new Error('The page shell is incomplete.');

	const callout = document.createElement('p');
	callout.className = 'challenge-callout';
	callout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>';
	hero.insertAdjacentElement('afterend', callout);

	const challenge = document.createElement('section');
	challenge.id = 'challenge';
	challenge.setAttribute('aria-label', 'Challenge');
	main.append(challenge);

	const redirectLegacyChallengeHash = (): void => {
		if (location.hash !== '#attack-challenge' && location.hash !== '#student-adversary') return;
		history.replaceState(null, '', '#challenge');
		challenge.scrollIntoView({ block: 'start' });
	};
	redirectLegacyChallengeHash();
	window.addEventListener('hashchange', redirectLegacyChallengeHash);
}

/** Further reading had the address #lecture-reading before; shared links to it still land there.
 * Runs after every exhibit is drawn, because they all sit above the section. */
function installReadingRedirect(): void {
	const redirectLegacyReadingHash = (): void => {
		if (location.hash !== '#lecture-reading') return;
		history.replaceState(null, '', '#further-reading');
		document.getElementById('further-reading')?.scrollIntoView({ block: 'start' });
	};
	redirectLegacyReadingHash();
	window.addEventListener('hashchange', redirectLegacyReadingHash);
}

/** While the page scrolls, the strip link of the exhibit being read carries aria-current="true",
 * which the strip underlines in the accent colour. */
function installExhibitStrip(): void {
	const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
	const markCurrent = (): void => {
		let current = 0;
		links.forEach((link, index) => {
			const target = document.getElementById(link.hash.slice(1));
			if (target && target.getBoundingClientRect().top <= 120) current = index;
		});
		links.forEach((link, index) => {
			if (index === current) link.setAttribute('aria-current', 'true');
			else link.removeAttribute('aria-current');
		});
	};
	markCurrent();
	window.addEventListener('scroll', markCurrent, { passive: true });
	window.addEventListener('resize', markCurrent);
}

initUI();
mountReidentification();
mountSwapOrNotPanel();
installChallenge();
mountMrChallenge();
installReadingRedirect();
installExhibitStrip();
installThemeToggle();
