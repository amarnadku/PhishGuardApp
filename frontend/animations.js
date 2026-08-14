/**
 * PhishGuard - Scroll Animations & Micro-Interactions
 * Shared across all pages. Loaded via <script src="animations.js" defer></script>
 *
 * Features:
 *  - IntersectionObserver scroll reveals (fade/zoom/blur/slide)
 *  - Auto-tagging of common elements so pages need minimal markup changes
 *  - Scroll progress bar
 *  - Navbar shrink-on-scroll
 *  - Animated count-up numbers
 *  - 3D tilt on cards (pointer-reactive)
 *  - Magnetic buttons
 *  - Parallax background orbs
 *  - Back-to-top button
 */
(function () {
  'use strict';

  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ============================================================
  // 1. SCROLL PROGRESS BAR
  // ============================================================
  function initScrollProgress() {
    const bar = document.createElement('div');
    bar.className = 'scroll-progress';
    document.body.appendChild(bar);

    const update = () => {
      const scrollTop = window.scrollY;
      const docHeight = document.documentElement.scrollHeight - window.innerHeight;
      const pct = docHeight > 0 ? (scrollTop / docHeight) * 100 : 0;
      bar.style.width = pct + '%';
    };
    window.addEventListener('scroll', update, { passive: true });
    update();
  }

  // ============================================================
  // 2. AUTO-TAG COMMON ELEMENTS FOR REVEAL
  //    (so existing pages animate without hand-editing markup)
  // ============================================================
  function autoTagReveals() {
    const selectors = [
      '.glass-card',
      '.card-3d',
      '.stat-card',
      '.feature-card',
      '.history-item',
      '.intel-card',
      '.page-header',
      '.auth-card',
      '.data-table',
      '.tabs',
    ];

    document.querySelectorAll(selectors.join(',')).forEach((el) => {
      if (!el.hasAttribute('data-reveal') && !el.closest('[data-no-reveal]')) {
        el.setAttribute('data-reveal', 'fade-up');
      }
    });

    // Stagger grids of cards
    document.querySelectorAll('.dashboard-grid, .features-grid, .intel-grid').forEach((grid) => {
      // Only stagger if children aren't individually revealed elsewhere
      grid.querySelectorAll('[data-reveal]').forEach((c) => c.removeAttribute('data-reveal'));
      grid.setAttribute('data-reveal-stagger', '');
    });
  }

  // ============================================================
  // 3. INTERSECTION OBSERVER REVEALS
  // ============================================================
  function initReveals() {
    const revealEls = document.querySelectorAll('[data-reveal], [data-reveal-stagger]');
    if (!revealEls.length) return;

    if (prefersReduced || !('IntersectionObserver' in window)) {
      revealEls.forEach((el) => el.classList.add('revealed'));
      return;
    }

    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const el = entry.target;
            const delay = el.getAttribute('data-reveal-delay');
            if (delay) {
              el.style.transitionDelay = delay + 'ms';
            }
            el.classList.add('revealed');
            obs.unobserve(el);
          }
        });
      },
      {
        threshold: 0.12,
        rootMargin: '0px 0px -8% 0px',
      }
    );

    revealEls.forEach((el) => observer.observe(el));
  }

  // ============================================================
  // 4. NAVBAR SHRINK ON SCROLL
  // ============================================================
  function initNavbarScroll() {
    const navbar = document.querySelector('.navbar');
    if (!navbar) return;

    const onScroll = () => {
      if (window.scrollY > 30) {
        navbar.classList.add('scrolled');
      } else {
        navbar.classList.remove('scrolled');
      }
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  // ============================================================
  // 5. ANIMATED COUNT-UP NUMBERS
  //    Add data-count="97.8" (optional data-suffix / data-prefix)
  // ============================================================
  function animateCount(el) {
    const target = parseFloat(el.getAttribute('data-count'));
    if (isNaN(target)) return;
    const suffix = el.getAttribute('data-suffix') || '';
    const prefix = el.getAttribute('data-prefix') || '';
    const decimals = (el.getAttribute('data-count').split('.')[1] || '').length;
    const duration = 1400;
    const start = performance.now();

    function tick(now) {
      const progress = Math.min((now - start) / duration, 1);
      // easeOutExpo
      const eased = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress);
      const value = target * eased;
      el.textContent = prefix + value.toFixed(decimals) + suffix;
      if (progress < 1) requestAnimationFrame(tick);
      else el.textContent = prefix + target.toFixed(decimals) + suffix;
    }
    requestAnimationFrame(tick);
  }

  function initCounters() {
    const counters = document.querySelectorAll('[data-count]');
    if (!counters.length) return;

    if (prefersReduced || !('IntersectionObserver' in window)) {
      counters.forEach(animateCount);
      return;
    }

    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            animateCount(entry.target);
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.5 }
    );
    counters.forEach((c) => observer.observe(c));
  }

  // ============================================================
  // 6. 3D TILT ON CARDS (pointer-reactive)
  // ============================================================
  function initTilt() {
    if (prefersReduced) return;
    if (window.matchMedia('(hover: none)').matches) return; // skip on touch

    document.querySelectorAll('.card-3d').forEach((card) => {
      const strength = 8; // max degrees
      card.addEventListener('mousemove', (e) => {
        const rect = card.getBoundingClientRect();
        const px = (e.clientX - rect.left) / rect.width - 0.5;
        const py = (e.clientY - rect.top) / rect.height - 0.5;
        card.style.transform =
          `translateY(-8px) scale(1.015) perspective(900px) rotateY(${px * strength}deg) rotateX(${-py * strength}deg)`;
      });
      card.addEventListener('mouseleave', () => {
        card.style.transform = '';
      });
    });
  }

  // ============================================================
  // 7. MAGNETIC BUTTONS
  // ============================================================
  function initMagnetic() {
    if (prefersReduced) return;
    if (window.matchMedia('(hover: none)').matches) return;

    document.querySelectorAll('.btn-lg').forEach((btn) => {
      btn.addEventListener('mousemove', (e) => {
        const rect = btn.getBoundingClientRect();
        const x = e.clientX - rect.left - rect.width / 2;
        const y = e.clientY - rect.top - rect.height / 2;
        btn.style.transform = `translate(${x * 0.15}px, ${y * 0.25 - 3}px)`;
      });
      btn.addEventListener('mouseleave', () => {
        btn.style.transform = '';
      });
    });
  }

  // ============================================================
  // 8. PARALLAX BACKGROUND ORBS
  // ============================================================
  function initParallax() {
    if (prefersReduced) return;
    let ticking = false;
    window.addEventListener(
      'scroll',
      () => {
        if (!ticking) {
          requestAnimationFrame(() => {
            document.body.style.setProperty('--scroll', window.scrollY);
            ticking = false;
          });
          ticking = true;
        }
      },
      { passive: true }
    );
  }

  // ============================================================
  // 9. BACK-TO-TOP BUTTON
  // ============================================================
  function initBackToTop() {
    const btn = document.createElement('button');
    btn.className = 'back-to-top';
    btn.setAttribute('aria-label', 'Back to top');
    btn.innerHTML = '&#8593;';
    document.body.appendChild(btn);

    btn.addEventListener('click', () => {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    window.addEventListener(
      'scroll',
      () => {
        if (window.scrollY > 400) btn.classList.add('visible');
        else btn.classList.remove('visible');
      },
      { passive: true }
    );
  }

  // ============================================================
  // 10. FLUID PARALLAX (lerp-eased depth layers)
  //     Elements with [data-parallax="<speed>"] drift on scroll.
  //     Optional [data-parallax-rotate="<factor>"] adds slow spin.
  //     Motion is eased every frame so it trails the scroll for a
  //     smooth, floaty, "liquid" feel rather than a rigid lock.
  // ============================================================
  function initFluidParallax() {
    if (prefersReduced) return;
    const els = Array.from(document.querySelectorAll('[data-parallax]'));
    if (!els.length) return;

    const items = els.map((el) => ({
      el,
      speed: parseFloat(el.getAttribute('data-parallax')) || 0,
      rot: parseFloat(el.getAttribute('data-parallax-rotate')) || 0,
      base: el.getAttribute('data-parallax-base') || '', // preserve any CSS transform (e.g. tilt)
      current: 0,
      target: 0,
    }));

    let rafId = null;

    function setTargets() {
      const y = window.scrollY;
      for (const it of items) it.target = y * it.speed;
      if (rafId === null) rafId = requestAnimationFrame(loop);
    }

    function loop() {
      let moving = false;
      for (const it of items) {
        const diff = it.target - it.current;
        if (Math.abs(diff) > 0.06) moving = true;
        it.current += diff * 0.085; // easing factor -> fluid trailing motion
        const r = it.current * it.rot;
        it.el.style.transform =
          (it.base ? it.base + ' ' : '') +
          'translate3d(0,' + it.current.toFixed(2) + 'px,0)' +
          (it.rot ? ' rotate(' + r.toFixed(2) + 'deg)' : '');
      }
      rafId = moving ? requestAnimationFrame(loop) : null;
    }

    window.addEventListener('scroll', setTargets, { passive: true });
    window.addEventListener('resize', setTargets);
    setTargets();
  }

  // ============================================================
  // 11. HOW-IT-WORKS PROGRESS LINE (scroll-scrubbed)
  //     Fills the connecting line as the section moves through view.
  // ============================================================
  function initStepLine() {
    const fill = document.getElementById('stepLineFill');
    const section = document.querySelector('.how-section');
    if (!fill || !section) return;

    if (prefersReduced) {
      fill.style.width = '100%';
      return;
    }

    let ticking = false;
    function update() {
      const rect = section.getBoundingClientRect();
      const vh = window.innerHeight;
      // Start filling as the section enters the lower viewport,
      // reach 100% around the time it hits center.
      const progress = (vh * 0.85 - rect.top) / (rect.height * 0.7);
      const clamped = Math.max(0, Math.min(1, progress));
      fill.style.width = (clamped * 100).toFixed(1) + '%';
      ticking = false;
    }
    function onScroll() {
      if (!ticking) {
        requestAnimationFrame(update);
        ticking = true;
      }
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    update();
  }

  // ============================================================
  // 12. RESPONSIVE MOBILE NAVIGATION
  // ============================================================
  function initMobileNav() {
    const navToggle = document.getElementById('navToggle') || document.querySelector('.nav-toggle');
    const navLinks = document.getElementById('navLinks') || document.querySelector('.nav-links');
    if (!navToggle || !navLinks) return;

    function toggleMenu(forceState) {
      const currentState = navToggle.getAttribute('aria-expanded') === 'true';
      const newState = forceState !== undefined ? forceState : !currentState;
      navToggle.setAttribute('aria-expanded', String(newState));
      navToggle.classList.toggle('active', newState);
      navLinks.classList.toggle('open', newState);
      document.body.classList.toggle('nav-open', newState);
    }

    navToggle.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleMenu();
    });

    // Close when clicking any navigation link
    navLinks.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => toggleMenu(false));
    });

    // Close when clicking outside of navbar
    document.addEventListener('click', (e) => {
      if (!navLinks.contains(e.target) && !navToggle.contains(e.target)) {
        toggleMenu(false);
      }
    });

    // Close on Escape key
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') toggleMenu(false);
    });
  }

  // ============================================================
  // INIT ALL
  // ============================================================
  function init() {
    autoTagReveals();
    initReveals();
    initScrollProgress();
    initNavbarScroll();
    initMobileNav();
    initCounters();
    initTilt();
    initMagnetic();
    initParallax();
    initFluidParallax();
    initStepLine();
    initBackToTop();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

