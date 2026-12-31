using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using ProxyControl.Models;

namespace ProxyControl.Services
{
    public class ChangelogService
    {
        public static List<ChangelogCategory> GetReleaseNotes(string version)
        {
            var categories = new List<ChangelogCategory>();

            var fwCategory = new ChangelogCategory { CategoryName = "◆ FireWall, правила и диагностика" };
            fwCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Полные пути к .exe и кнопка исправления",
                Description = "Правила Прокси теперь всегда сохраняют полный путь к программе, а в заголовках списка отображается короткое имя процесса. В Настройках появилась кнопка «Исправить» для старых правил.",
                Tag = "New",
                TagColor = "#10B981"
            });
            fwCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Обновлённый симулятор КПП 1 / КПП 2",
                Description = "Добавлены цветные бейджи решений, отдельные карточки FireWall и Прокси, человекопонятные названия правил вместо внутренних кодов и выровненные поля ввода.",
                Tag = "Improved",
                TagColor = "#6366F1"
            });
            fwCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Честные статусы и окна объяснений («i»)",
                Description = "Сетевые, DNS и upstream-ошибки отделены от «Blocked Rule». Рядом с бейджами в FireWall, «Логах» и «Активности» появилась круглая кнопка «i» с понятным объяснением причины.",
                Tag = "Fixed",
                TagColor = "#F59E0B"
            });
            fwCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Предупреждения и проверка хэшей SHA-256",
                Description = "В строках правил FireWall отображается значок ⚠ с причиной (нет файла / нет прокси / конфликт), автообновление хэша самого ProxyControl.exe после пересборки и fail-closed при пропавшем файле.",
                Tag = "Improved",
                TagColor = "#06B6D4"
            });

            var proxyCategory = new ChangelogCategory { CategoryName = "◆ Прокси, DNS и режимы" };
            proxyCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Исправлены DNS-петля и утечки",
                Description = "Устранена петля DNS между sing-box и ProxyControl, проксируемый DNS в sing-box идёт через proxy, в Xray TUN добавлен dns-outbound и стратегия IPOnDemand для LanOnly.",
                Tag = "Fixed",
                TagColor = "#10B981"
            });
            proxyCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Локальный трафик и WebView (127.0.0.1)",
                Description = "AllowLocalTraffic теперь сразу применяется к FireWall, разрешает Loopback/LAN и стоит до общих правил прокси в sing-box и Xray. Наследование InheritToChildren поддержано и в симуляторе.",
                Tag = "Fixed",
                TagColor = "#F59E0B"
            });
            proxyCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Векторные флаги стран и IPv6 в подписках",
                Description = "Настоящие векторные флаги стран отображаются в списке прокси и на главном экране. Исправлен разбор IPv6-серверов и сохранение прокси по умолчанию.",
                Tag = "New",
                TagColor = "#8B5CF6"
            });

            var uiCategory = new ChangelogCategory { CategoryName = "◆ Интерфейс, скорость и стабильность" };
            uiCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Быстрый старт (ReadyToRun и ленивые панели)",
                Description = "Включена предкомпиляция ReadyToRun, ленивая загрузка боковых панелей, кэширование проверки конфигов ядер и ускорена служба FireWall.",
                Tag = "Perf",
                TagColor = "#06B6D4"
            });
            uiCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Удобные списки и независимое скрытие ПО",
                Description = "Заморозка ленты событий FireWall при прокрутке вниз, устранено мигание строк при наведении, восстановление скрытых процессов работает независимо в FireWall и в «Логах»/«Активности».",
                Tag = "Improved",
                TagColor = "#10B981"
            });
            uiCategory.Items.Add(new ChangelogEntry
            {
                Icon = "▸",
                Title = "Полная локализация RU/EN и трей",
                Description = "Переведены оставшиеся выпадающие списки и статусы (1230+ ключей), исправлено открытие контекстного меню в трее и ложные уведомления об обновлениях.",
                Tag = "Fixed",
                TagColor = "#EC4899"
            });

            categories.Add(fwCategory);
            categories.Add(proxyCategory);
            categories.Add(uiCategory);

            return categories;
        }

        public static List<ChangelogEntry> ParseMarkdownChangelog(string markdown)
        {
            var entries = new List<ChangelogEntry>();
            if (string.IsNullOrWhiteSpace(markdown)) return entries;

            string currentTag = "New";
            string currentTagColor = "#3B82F6";
            string currentIcon = "•";

            var lines = markdown.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.None);
            foreach (var rawLine in lines)
            {
                string line = rawLine.Trim();
                if (string.IsNullOrEmpty(line)) continue;

                // Поддержка заголовков ## / ###
                if (line.StartsWith("##"))
                {
                    string heading = CleanMarkdownFormatting(line.TrimStart('#', ' ').Trim());
                    if (string.IsNullOrEmpty(heading)) continue;

                    if (heading.Contains("fix", StringComparison.OrdinalIgnoreCase) || heading.Contains("исправ", StringComparison.OrdinalIgnoreCase))
                    {
                        currentTag = "Fixed";
                        currentTagColor = "#F59E0B";
                        currentIcon = "▸";
                    }
                    else if (heading.Contains("improv", StringComparison.OrdinalIgnoreCase) || heading.Contains("улучш", StringComparison.OrdinalIgnoreCase))
                    {
                        currentTag = "Improved";
                        currentTagColor = "#06B6D4";
                        currentIcon = "▸";
                    }
                    else
                    {
                        currentTag = "New";
                        currentTagColor = "#10B981";
                        currentIcon = "•";
                    }

                    entries.Add(new ChangelogEntry
                    {
                        Icon = currentIcon,
                        Title = heading,
                        Description = string.Empty,
                        Tag = currentTag,
                        TagColor = currentTagColor
                    });
                    continue;
                }

                var numberedMatch = Regex.Match(line, @"^\d+[\.\)]\s+(.*)$");
                bool isBullet = line.StartsWith("-") || line.StartsWith("*") || line.StartsWith("•");
                if (isBullet || numberedMatch.Success)
                {
                    line = isBullet
                        ? line.TrimStart('-', '*', '•', ' ').Trim()
                        : numberedMatch.Groups[1].Value.Trim();

                    string tag = currentTag;
                    string tagColor = currentTagColor;
                    string icon = currentIcon;

                    if (line.StartsWith("[New]", StringComparison.OrdinalIgnoreCase) || line.StartsWith("New:", StringComparison.OrdinalIgnoreCase))
                    {
                        tag = "New";
                        tagColor = "#10B981";
                        icon = "✨";
                        line = Regex.Replace(line, @"^\[?New\]?:?\s*", "", RegexOptions.IgnoreCase);
                    }
                    else if (line.StartsWith("[Fix]", StringComparison.OrdinalIgnoreCase) || line.StartsWith("[Fixed]", StringComparison.OrdinalIgnoreCase) || line.StartsWith("Fix:", StringComparison.OrdinalIgnoreCase))
                    {
                        tag = "Fixed";
                        tagColor = "#F59E0B";
                        icon = "🛠️";
                        line = Regex.Replace(line, @"^\[?Fixed?\]?:?\s*", "", RegexOptions.IgnoreCase);
                    }
                    else if (line.StartsWith("[Improvement]", StringComparison.OrdinalIgnoreCase) || line.StartsWith("[Improved]", StringComparison.OrdinalIgnoreCase) || line.StartsWith("Improved:", StringComparison.OrdinalIgnoreCase))
                    {
                        tag = "Improved";
                        tagColor = "#06B6D4";
                        icon = "⚡";
                        line = Regex.Replace(line, @"^\[?Improved?\]?:?\s*", "", RegexOptions.IgnoreCase);
                    }

                    line = CleanMarkdownFormatting(line);

                    string title = line;
                    string desc = string.Empty;
                    int colonIndex = line.IndexOf(':');
                    if (colonIndex > 0 && colonIndex < 40)
                    {
                        title = line.Substring(0, colonIndex).Trim();
                        desc = line.Substring(colonIndex + 1).Trim();
                    }

                    entries.Add(new ChangelogEntry
                    {
                        Icon = icon,
                        Title = title,
                        Description = desc,
                        Tag = tag,
                        TagColor = tagColor
                    });
                }
            }

            return entries;
        }

        private static string CleanMarkdownFormatting(string text)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            text = Regex.Replace(text, @"\*\*(.*?)\*\*", "$1");
            text = Regex.Replace(text, @"`([^`]+)`", "$1");
            return text.Trim();
        }
    }
}
