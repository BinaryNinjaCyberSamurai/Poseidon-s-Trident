#!/bin/sh
# Print the variables of a temporary AWS role, so a shell can use them:
#
#     eval "$(./assume_role.sh arn:aws:iam::123456789012:role/trident-deploy)"
#
# Needs the AWS CLI and jq.
set -eu

if [ $# -ne 1 ]; then
    echo "Usage: eval \"\$(./assume_role.sh ROLE_ARN)\"" >&2
    exit 2
fi

aws sts assume-role --role-arn "$1" --role-session-name poseidons-trident |
    jq -r '.Credentials | @sh "export AWS_ACCESS_KEY_ID=\(.AccessKeyId)
export AWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)
export AWS_SESSION_TOKEN=\(.SessionToken)"'
