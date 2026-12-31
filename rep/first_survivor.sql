-- A receipt (run, burst) survives even when its first report is missing.
-- 'visible' is set by the replay driver. The rank has no access to 'role'.
WITH ranked AS (
  SELECT run, burst, stamp, result,
         ROW_NUMBER() OVER (PARTITION BY run, burst ORDER BY stamp) AS pos
  FROM reports WHERE visible = 1
), flagged AS (
  SELECT run, burst, stamp, result
  FROM reports WHERE visible = 1 AND role = 1
)
SELECT t.run, t.burst, r.stamp, r.result, f.stamp, f.result
FROM receipts t
LEFT JOIN ranked r ON t.run = r.run AND t.burst = r.burst AND r.pos = 1
LEFT JOIN flagged f ON t.run = f.run AND t.burst = f.burst
ORDER BY t.run, t.burst;
