"use strict";

// Progressive enhancement for the dashboard. Every page works without this
// script: it adds a theme toggle, a collapsible mobile menu and optional
// confirmation prompts.

(function () {
    var root = document.documentElement;
    var KEY = "cvebeacon-theme";

    // Browser storage can be blocked or throw; never depend on it.
    function readTheme() {
        try {
            var value = window.localStorage.getItem(KEY);
            return value === "light" || value === "dark" ? value : null;
        } catch (error) {
            return null;
        }
    }

    function saveTheme(value) {
        try {
            window.localStorage.setItem(KEY, value);
        } catch (error) {
            // The choice then applies to this page view only.
        }
    }

    function systemTheme() {
        return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }

    function currentTheme() {
        return root.getAttribute("data-theme") || systemTheme();
    }

    // Runs while the page head loads, so the saved theme shows without a flash.
    root.classList.add("js");
    var saved = readTheme();
    if (saved) root.setAttribute("data-theme", saved);

    function syncToggle(button) {
        var theme = currentTheme();
        button.setAttribute("data-mode", theme);
        var label = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
        button.setAttribute("aria-label", label);
        button.setAttribute("title", label);
    }

    document.addEventListener("DOMContentLoaded", function () {
        function focusTarget(target) {
            if (!target || !target.getClientRects().length) return;
            if (target.tabIndex < 0) target.tabIndex = -1;
            target.focus({preventScroll: true});
        }
        function jump() {
            focusTarget(document.querySelector("main :target"));
        }
        window.addEventListener("hashchange", jump);
        // A form without an action can keep the skip link's fragment on submission.
        window.addEventListener("pageshow", function (event) {
            if (event.persisted || document.querySelector("[autofocus]")) return;
            var submitted = document.querySelector("main[data-submitted]");
            var feedback = submitted && submitted.querySelector("[aria-invalid=true], .callout-danger");
            if (feedback) {
                focusTarget(feedback);
                feedback.scrollIntoView({block: "center"});
            } else if (location.hash) jump();
            else if (submitted) focusTarget(submitted.querySelector("h1"));
        });

        var shortcuts = document.getElementById("home-shortcuts");
        if (shortcuts) {
            var key = "cvebeacon-home-shortcuts";
            var groups = document.querySelectorAll("[data-shortcuts]");
            function showShortcuts(value) {
                shortcuts.value = value;
                if (!shortcuts.value) shortcuts.value = "default";
                groups.forEach(function (group) {
                    group.hidden = !group.dataset.shortcuts.split(" ").includes(shortcuts.value);
                });
            }
            function restoreShortcuts() {
                try {
                    showShortcuts(window.localStorage.getItem(key) || "default");
                } catch (error) {
                    showShortcuts("default");
                }
            }
            restoreShortcuts();
            shortcuts.parentElement.hidden = false;
            shortcuts.addEventListener("change", function () {
                showShortcuts(shortcuts.value);
                try {
                    if (shortcuts.value === "default") window.localStorage.removeItem(key);
                    else window.localStorage.setItem(key, shortcuts.value);
                } catch (error) {
                    // The shortcuts still work on this page.
                }
            });
            window.addEventListener("pageshow", function (event) {
                if (event.persisted) restoreShortcuts();
            });
        }

        var themeButton = document.querySelector(".theme-toggle");
        if (themeButton) {
            syncToggle(themeButton);
            themeButton.addEventListener("click", function () {
                var next = currentTheme() === "dark" ? "light" : "dark";
                root.setAttribute("data-theme", next);
                saveTheme(next);
                syncToggle(themeButton);
            });
            if (window.matchMedia) {
                var query = window.matchMedia("(prefers-color-scheme: dark)");
                var follow = function () { syncToggle(themeButton); };
                if (query.addEventListener) query.addEventListener("change", follow);
            }
        }

        var menuButton = document.querySelector(".nav-toggle");
        if (menuButton) {
            var setOpen = function (open) {
                if (open) root.setAttribute("data-nav", "open");
                else root.removeAttribute("data-nav");
                menuButton.setAttribute("aria-expanded", open ? "true" : "false");
            };
            menuButton.addEventListener("click", function () {
                setOpen(menuButton.getAttribute("aria-expanded") !== "true");
            });
            document.addEventListener("keydown", function (event) {
                if (event.key === "Escape" && menuButton.getAttribute("aria-expanded") === "true") {
                    setOpen(false);
                    menuButton.focus();
                }
            });
        }

        // Browsers centre a tall region on focus, hiding its headers and first rows.
        document.addEventListener("focusin", function (event) {
            var region = event.target;
            if (region.matches(".table-wrap:focus-visible") &&
                    (region.scrollWidth > region.clientWidth || region.clientHeight > window.innerHeight)) {
                region.scrollLeft = 0;
                region.scrollIntoView({block: "start"});
            }
        });
    });

    // Optional confirmation: <form data-confirm="..."> or <button data-confirm="...">.
    document.addEventListener("submit", function (event) {
        var form = event.target;
        var source = event.submitter && event.submitter.getAttribute("data-confirm") ? event.submitter : form;
        var message = source.getAttribute && source.getAttribute("data-confirm");
        if (message && !window.confirm(message)) event.preventDefault();
    });
})();
