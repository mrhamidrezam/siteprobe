<?php

declare(strict_types=1);

namespace SiteProbe\Security;

enum SecurityGrade: string
{
    case APlus = 'A+';
    case A = 'A';
    case B = 'B';
    case C = 'C';
    case D = 'D';
    case F = 'F';

    public static function fromScore(int $score): self
    {
        return match (true) {
            $score >= 95 => self::APlus,
            $score >= 85 => self::A,
            $score >= 70 => self::B,
            $score >= 55 => self::C,
            $score >= 40 => self::D,
            default => self::F,
        };
    }

    public function rank(): int
    {
        return match ($this) {
            self::APlus => 6,
            self::A => 5,
            self::B => 4,
            self::C => 3,
            self::D => 2,
            self::F => 1,
        };
    }

    public function meetsMinimum(self $minimum): bool
    {
        return $this->rank() >= $minimum->rank();
    }
}
