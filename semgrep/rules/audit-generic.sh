#!/bin/sh
# .sh 中的引号值与 export 形态
# ruleid: audit.generic.hardcoded-secret
export API_KEY="Sup3rS3cret99"
# ruleid: audit.generic.hardcoded-secret
export DB_PASSWORD="P@ssw0rd_2024!"
# ruleid: audit.generic.hardcoded-secret-config
export API_KEY=Sup3rS3cret99
# ok: audit.generic.hardcoded-secret
export API_KEY="$API_KEY"
