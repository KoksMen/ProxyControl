namespace ProxyControl.Domain;

/// <summary>
/// Shared schedule and expiration evaluation for PolicyRule (used by PolicyEvaluator and core config generators).
/// </summary>
public static class PolicyRuleSchedule
{
    public static bool IsActiveAt(PolicyRule rule, DateTimeOffset now)
    {
        if (!rule.IsEnabled)
        {
            return false;
        }

        if (rule.ExpiresAtUtc.HasValue && now >= rule.ExpiresAtUtc.Value)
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
}
