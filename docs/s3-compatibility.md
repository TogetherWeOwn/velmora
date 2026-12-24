# S3 compatibility

## Large uploads

On endpoints with the 1 TB profile enabled, one S3 object can hold
1,000,000,000,000 bytes. Upload a local file with 96 MiB parts. A
1 TB file takes 9,935 parts at that size. A multipart upload accepts at
most 10,000 parts. `UploadPart` accepts up to 99 MiB of decoded data
per part. `UploadPartCopy` accepts up to 16 MiB per copied part. Every
part except the last must be at least 5 MiB. Check your available
storage quota before starting a large upload.

With an existing AWS CLI profile named `s3big`, set the classic S3
transfer client and start with two concurrent requests for large parts.
AWS CLI interprets `96MB` as 96 MiB.

```sh
aws configure set s3.preferred_transfer_client classic --profile s3big
aws configure set s3.multipart_threshold 96MB --profile s3big
aws configure set s3.multipart_chunksize 96MB --profile s3big
aws configure set s3.max_concurrent_requests 2 --profile s3big
aws --profile s3big --endpoint-url "$S3_ENDPOINT" s3 cp ./large-file "s3://$BUCKET/large-file"
```

With an existing rclone remote named `s3big`, `96M` means 96 MiB.
Set the upload cutoff so files above the request cap use multipart upload.

```sh
rclone copyto ./large-file "s3big:$BUCKET/large-file" \
  --s3-chunk-size 96M --s3-upload-cutoff 96M --s3-upload-concurrency 2
```

If S3 returns `InvalidArgument` for the part count, divide the file
size in bytes by 10,000 and round up to find the minimum part size.
`EntityTooLarge` reports the decoded part or object limit. A Cloudflare
`413` means the request with its transfer framing exceeded the edge limit.
The multipart ETag identifies the part list. For a whole-file checksum,
compare the local SHA-256 with that of the downloaded object.

## Bucket CORS

On endpoints with bucket CORS enabled, configure CORS with `PutBucketCors`,
inspect it with `GetBucketCors`, and remove it with `DeleteBucketCors`. These
are signed, path-style S3 bucket operations and use the same bucket grant
checks as other S3 operations. `GetBucketCors` on a bucket with no CORS
configuration returns `404 NoSuchCORSConfiguration`.

For example, save this as `cors.json` to allow a web app to use signed PUTs
and read the resulting ETag:

```json
{
  "CORSRules": [
    {
      "AllowedOrigins": ["https://app.example.com"],
      "AllowedMethods": ["PUT"],
      "AllowedHeaders": ["authorization", "content-type", "x-amz-*"],
      "ExposeHeaders": ["ETag"],
      "MaxAgeSeconds": 600,
      "ID": "browser-upload"
    }
  ]
}
```

```sh
aws --endpoint-url "$S3_ENDPOINT" s3api put-bucket-cors --bucket "$BUCKET" \
  --cors-configuration file://cors.json
aws --endpoint-url "$S3_ENDPOINT" s3api get-bucket-cors --bucket "$BUCKET"
aws --endpoint-url "$S3_ENDPOINT" s3api delete-bucket-cors --bucket "$BUCKET"
```

A web app that moves or deletes files by their generation also lists
`x-velmora-generation` in `ExposeHeaders`, see
[Conditional writes](conditional-writes.md#deleting-one-generation).

A configuration can contain up to 100 rules and 64 KiB of XML. Use the
browser's exact origin (scheme, host and port if non-default, with no path).
Custom browser schemes such as `chrome-extension://` and `capacitor://` are
supported. One wildcard per allowed origin or allowed request header is
supported.
Methods are `GET`, `PUT`, `POST`, `DELETE`, and `HEAD`. The first rule that
matches the origin, method, and all requested header names answers browser
preflight. Add `POST` or `DELETE` if the app initiates, completes, or aborts
multipart uploads in the browser.

An OPTIONS preflight does not need a signature and does not check whether
an object exists. The actual S3 request still needs valid SigV4 authorization
or a presigned URL. Matching responses, including request-size and similar
S3 errors, carry CORS headers. A specific origin match can include
`Access-Control-Allow-Credentials: true`; a literal `*` match never does.
CORS does not make objects public. Changes can take up to 60 seconds to reach
all server instances; browsers may also retain a successful preflight for the
configured `MaxAgeSeconds`.

CORS configuration is not part of object recovery records. After a rebuild
from those records, run `put-bucket-cors` again for each configured bucket.
