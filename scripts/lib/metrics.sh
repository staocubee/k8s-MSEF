#!/usr/bin/env bash

###############################################################################
# Metric Library
###############################################################################

# REMOVED ORACLE. The v1 implementation matched any of "denied|forbidden|failed|
# required|..." and therefore counted TLS, auth and schema errors as blocks.
# Use scripts/measure_admission.py (classify) instead.
admission_blocked() {
    echo "admission_blocked: v1 oracle removed, use scripts/measure_admission.py" >&2
    return 2

    echo "$1" | grep -Eiq \
        "denied|forbidden|violation|violates|admission webhook|failed validation|required|not allowed|disallowed"

}

calculate_ratio() {
    awk "BEGIN {printf \"%.2f\", $1/$2}"
}

score() {

    awk -v a="$1" -v b="$2" \
        'BEGIN{
            if(b==0) { print "score: denominator is 0, refusing to invent a value" > "/dev/stderr"; exit 1 }
            printf "%.2f",a/b
        }'

}

average3() {

    awk \
        -v a="$1" \
        -v b="$2" \
        -v c="$3" \
        'BEGIN{
            printf "%.2f",(a+b+c)/3
        }'

}
