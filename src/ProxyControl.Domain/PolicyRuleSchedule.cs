using ProxyControl.Contracts;

namespace ProxyControl.Domain;

/// <summary>
/// Shared schedule and expiration evaluation for PolicyRule (used by PolicyEvaluator and core config generators).
/// </summary>
public static class PolicyRuleSchedule
{
    private static readonly TimeSpan BootTimeTolerance = TimeSpan.FromSeconds(30);

    private static DateTimeOffset ResolveBootTimeUtc(DateTimeOffset? currentBootTimeUtc) =>
        currentBootTimeUtc ?? (DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));

    private static bool IsExpiredAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc)
    {
        if (rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot)
        {
            DateTimeOffset bootTimeUtc = ResolveBootTimeUtc(currentBootTimeUtc);
            return !rule.ExpiresAtUtc.HasValue || rule.ExpiresAtUtc.Value < bootTimeUtc - BootTimeTolerance;
        }

        return rule.ExpiresAtUtc.HasValue && now >= rule.ExpiresAtUtc.Value;
    }

    public static bool IsActiveAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)
    {
        if (!rule.IsEnabled)
        {
            return false;
        }

        if (IsExpiredAt(rule, now, currentBootTimeUtc))
        {
            return false;
        }

        if (rule.IsScheduleEnabled)
        {
            TimeSpan time = now.TimeOfDay;
            bool isOvernight = rule.ScheduleStart.HasValue
                && rule.ScheduleEnd.HasValue
                && rule.ScheduleStart.Value > rule.ScheduleEnd.Value;

            if (isOvernight)
            {
                TimeSpan start = rule.ScheduleStart!.Value;
                TimeSpan end = rule.ScheduleEnd!.Value;
                if (time >= start)
                {
                    if (rule.ScheduleDays is { Count: > 0 } && !rule.ScheduleDays.Contains(now.DayOfWeek))
                    {
                        return false;
                    }
                }
                else if (time <= end)
                {
                    if (rule.ScheduleDays is { Count: > 0 } && !rule.ScheduleDays.Contains(now.AddDays(-1).DayOfWeek))
                    {
                        return false;
                    }
                }
                else
                {
                    return false;
                }
            }
            else
            {
                if (rule.ScheduleDays is { Count: > 0 } && !rule.ScheduleDays.Contains(now.DayOfWeek))
                {
                    return false;
                }

                if (rule.ScheduleStart.HasValue && time < rule.ScheduleStart.Value)
                {
                    return false;
                }

                if (rule.ScheduleEnd.HasValue && time > rule.ScheduleEnd.Value)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private readonly record struct WeekInterval(long StartTicks, long EndTicks, bool EndInclusive);

    private static readonly DayOfWeek[] AllDaysOfWeek =
    {
        DayOfWeek.Sunday,
        DayOfWeek.Monday,
        DayOfWeek.Tuesday,
        DayOfWeek.Wednesday,
        DayOfWeek.Thursday,
        DayOfWeek.Friday,
        DayOfWeek.Saturday
    };

    /// <summary>
    /// Returns true if two enabled rules can both be active simultaneously at some instant >= <paramref name="now"/>.
    /// </summary>
    public static bool RulesOverlap(PolicyRule a, PolicyRule b, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)
    {
        if (!a.IsEnabled || !b.IsEnabled)
        {
            return false;
        }

        if (IsExpiredAt(a, now, currentBootTimeUtc)
            || IsExpiredAt(b, now, currentBootTimeUtc))
        {
            return false;
        }

        List<WeekInterval> intervalsA = BuildWeekIntervals(a);
        List<WeekInterval> intervalsB = BuildWeekIntervals(b);
        List<WeekInterval> overlap = IntersectIntervals(intervalsA, intervalsB);
        if (overlap.Count == 0)
        {
            return false;
        }

        DateTimeOffset? horizonA = a.ExpirationMode == RuleExpirationMode.UntilSystemReboot ? null : a.ExpiresAtUtc;
        DateTimeOffset? horizonB = b.ExpirationMode == RuleExpirationMode.UntilSystemReboot ? null : b.ExpiresAtUtc;
        DateTimeOffset? horizonEnd = (horizonA, horizonB) switch
        {
            (DateTimeOffset ea, DateTimeOffset eb) => ea <= eb ? ea : eb,
            (DateTimeOffset ea, null) => ea,
            (null, DateTimeOffset eb) => eb,
            _ => null
        };

        const long weekTicks = 7 * TimeSpan.TicksPerDay;
        if (!horizonEnd.HasValue || (horizonEnd.Value - now).Ticks >= weekTicks)
        {
            return true;
        }

        DateTimeOffset localEnd = horizonEnd.Value.ToOffset(now.Offset);
        long startWeekTicks = (int)now.DayOfWeek * TimeSpan.TicksPerDay + now.TimeOfDay.Ticks;
        long spanTicks = (localEnd - now).Ticks;
        if (spanTicks <= 0)
        {
            return false;
        }

        var horizon = new List<WeekInterval>(2);
        if (startWeekTicks + spanTicks <= weekTicks)
        {
            horizon.Add(new WeekInterval(startWeekTicks, startWeekTicks + spanTicks, EndInclusive: false));
        }
        else
        {
            horizon.Add(new WeekInterval(startWeekTicks, weekTicks, EndInclusive: false));
            horizon.Add(new WeekInterval(0, startWeekTicks + spanTicks - weekTicks, EndInclusive: false));
        }

        return IntersectIntervals(overlap, horizon).Count > 0;
    }

    private static List<WeekInterval> BuildWeekIntervals(PolicyRule rule)
    {
        const long dayTicks = TimeSpan.TicksPerDay;
        const long weekTicks = 7 * dayTicks;

        if (!rule.IsScheduleEnabled)
        {
            return new List<WeekInterval> { new(0, weekTicks, EndInclusive: false) };
        }

        IEnumerable<DayOfWeek> days = rule.ScheduleDays is { Count: > 0 }
            ? rule.ScheduleDays.Distinct()
            : AllDaysOfWeek;

        var result = new List<WeekInterval>();
        bool isOvernight = rule.ScheduleStart.HasValue
            && rule.ScheduleEnd.HasValue
            && rule.ScheduleStart.Value > rule.ScheduleEnd.Value;

        if (isOvernight)
        {
            long startTicks = Math.Clamp(rule.ScheduleStart!.Value.Ticks, 0, dayTicks);
            long endTicks = Math.Clamp(rule.ScheduleEnd!.Value.Ticks, 0, dayTicks);
            foreach (DayOfWeek day in days)
            {
                int d = (int)day;
                int nextD = (d + 1) % 7;
                if (startTicks < dayTicks)
                {
                    result.Add(new WeekInterval(d * dayTicks + startTicks, (d + 1) * dayTicks, EndInclusive: false));
                }
                result.Add(new WeekInterval(nextD * dayTicks, nextD * dayTicks + endTicks, EndInclusive: true));
            }
        }
        else
        {
            long startTicks = Math.Clamp((rule.ScheduleStart ?? TimeSpan.Zero).Ticks, 0, dayTicks);
            bool hasEnd = rule.ScheduleEnd.HasValue;
            long endTicks = Math.Clamp((rule.ScheduleEnd ?? TimeSpan.FromDays(1)).Ticks, 0, dayTicks);
            if ((hasEnd && endTicks < startTicks) || (!hasEnd && startTicks >= dayTicks))
            {
                return result;
            }

            foreach (DayOfWeek day in days)
            {
                int d = (int)day;
                result.Add(new WeekInterval(d * dayTicks + startTicks, d * dayTicks + endTicks, EndInclusive: hasEnd));
            }
        }

        return result;
    }

    private static List<WeekInterval> IntersectIntervals(List<WeekInterval> first, List<WeekInterval> second)
    {
        var result = new List<WeekInterval>();
        foreach (WeekInterval a in first)
        {
            foreach (WeekInterval b in second)
            {
                long start = Math.Max(a.StartTicks, b.StartTicks);
                long end = Math.Min(a.EndTicks, b.EndTicks);
                bool endInclusive = (end != a.EndTicks || a.EndInclusive)
                    && (end != b.EndTicks || b.EndInclusive);
                if (start < end || (start == end && endInclusive))
                {
                    result.Add(new WeekInterval(start, end, endInclusive));
                }
            }
        }
        return result;
    }
}
