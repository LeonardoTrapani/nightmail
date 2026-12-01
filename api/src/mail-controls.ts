// Pure AWS documents, shared by Pulumi (writer) and the hosted Worker (verifier).
// Keep this in the API source tree so the self-hosted Docker build also includes it.
export const STAGING_PREFIX = 'staging/';
export const publicAccessBlock = { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true };
export const deliveryPolicy = {http:{defaultHealthyRetryPolicy:{minDelayTarget:20,maxDelayTarget:120,numRetries:30,numNoDelayRetries:0,numMinDelayRetries:2,numMaxDelayRetries:24,backoffFunction:'exponential'},disableSubscriptionOverrides:true}};
export const redrivePolicy = (region:string,account:string,prefix:'bane'|'nightmail'='bane') => ({deadLetterTargetArn:`arn:aws:sqs:${region}:${account}:${prefix}-inbound-dead-letters`});

export const productionMxBucket = 'nightmail-009882681002-mail-us-east-2';
export function lifecycleRules(pool:boolean, stagingDays: 3 | 6 = 3) {
  const expire = (ID:string, Filter:{Prefix:string}|{Tag:{Key:string;Value:string}}, Days:number) => ({ ID, Status:'Enabled' as const, Filter, Expiration:{Days} });
  const kind = (Value:string) => ({Tag:{Key:'bane-kind',Value}});
  return [expire('bane-staging',{Prefix:STAGING_PREFIX},stagingDays), expire('bane-unattributed',{Prefix:'quarantine/'},30),
    expire('bane-unreferenced-upload',kind('orphan'),1), expire('bane-raw-retention',kind('raw'),90), expire('bane-legacy-raw',{Prefix:'raw/'},90),
    ...(!pool ? [expire('bane-legacy-downloads',kind('legacy-raw'),1)] : []),
    {ID:'bane-abort-uploads',Status:'Enabled' as const,Filter:{Prefix:''},AbortIncompleteMultipartUpload:{DaysAfterInitiation:1}}];
}

// CopyObject reset LastModified during the production Ohio bucket migration. These tagged
// copies keep their original expiry dates. The writer and verifier must agree on the exact list.
export function copiedMailExpiryRules(bucket:string) {
  if (bucket!==productionMxBucket) return [];
  return ['2026-11-16','2026-11-17','2026-11-18','2026-11-19','2026-12-12','2026-12-15','2026-12-16','2027-02-10'].map(date=>({
    ID:`nightmail-copy-expiry-${date}`,Status:'Enabled' as const,
    Filter:{Tag:{Key:'nightmail-copy-expiry',Value:date}},Expiration:{Date:`${date}T00:00:00Z`},
  }));
}

const ruleSourceArn = (region:string,account:string,rulePrefix:string) => `arn:aws:ses:${region}:${account}:receipt-rule-set/*:receipt-rule/${rulePrefix}*`;
export function bucketPolicy(bucket:string,region:string,account:string,rulePrefix:string) {
  return { Version:'2012-10-17', Statement:[
    { Sid:'BaneSesInbound',Effect:'Allow',Principal:{Service:'ses.amazonaws.com'},Action:'s3:PutObject',Resource:`arn:aws:s3:::${bucket}/${STAGING_PREFIX}*`,Condition:{StringEquals:{'AWS:SourceAccount':account},ArnLike:{'AWS:SourceArn':ruleSourceArn(region,account,rulePrefix)}} },
    { Sid:'BaneTlsOnly',Effect:'Deny',Principal:'*',Action:'s3:*',Resource:[`arn:aws:s3:::${bucket}`,`arn:aws:s3:::${bucket}/*`],Condition:{Bool:{'aws:SecureTransport':'false'}} },
  ] };
}
const owner = (Resource:string,account:string) => ({ Sid:'BaneOwner',Effect:'Allow',Principal:{AWS:`arn:aws:iam::${account}:root`},Action:['sns:GetTopicAttributes','sns:SetTopicAttributes','sns:AddPermission','sns:RemovePermission','sns:DeleteTopic','sns:Subscribe','sns:ListSubscriptionsByTopic','sns:Publish'],Resource });
export function inboundPolicy(arn:string,region:string,account:string,rulePrefix:string) {
  return { Version:'2012-10-17',Statement:[owner(arn,account),
    { Sid:'BaneSesInbound',Effect:'Allow',Principal:{Service:'ses.amazonaws.com'},Action:'sns:Publish',Resource:arn,Condition:{StringEquals:{'AWS:SourceAccount':account},ArnLike:{'AWS:SourceArn':ruleSourceArn(region,account,rulePrefix)}} },
  ] };
}
export function feedbackPolicy(account:string,arn:{topic:string;sets:string[]},publish=true) {
  return { Version:'2012-10-17',Statement:[owner(arn.topic,account),...(publish ? [
    { Sid:'BaneSesPublish',Effect:'Allow',Principal:{Service:'ses.amazonaws.com'},Action:'sns:Publish',Resource:arn.topic,Condition:{StringEquals:{'AWS:SourceAccount':account,'AWS:SourceArn':arn.sets}} },
  ] : [])] };
}
// Pool configuration-set feedback (N7). Pulumi writes the event destinations and an operator
// creates the sets with these suppression options; the hosted Worker only verifies them.
// SEND is intentionally absent: acceptance is recorded from the SendEmail response.
export const FEEDBACK_EVENTS = ['DELIVERY','BOUNCE','COMPLAINT','REJECT','RENDERING_FAILURE','DELIVERY_DELAY','OPEN','CLICK'] as const;
export const POOL_STREAMS = ['transactional','marketing'] as const;
export const poolEventDestination = (prefix:'bane'|'bane-trusted'|'nightmail'|'nightmail-trusted',topicArn:string) =>
  ({ Name:`${prefix}-events`, Enabled:true, MatchingEventTypes:[...FEEDBACK_EVENTS], SnsDestination:{ TopicArn:topicArn } });
export const poolSuppression = (stream:typeof POOL_STREAMS[number]) => ({ SuppressedReasons:['BOUNCE','COMPLAINT'], SuppressionScope:'TENANT',
  ValidationOptions:{ ConditionThreshold: stream==='transactional' ? { ConditionThresholdEnabled:'DISABLED' } : { ConditionThresholdEnabled:'ENABLED', OverallConfidenceThreshold:{ ConfidenceVerdictThreshold:'MANAGED' } } } });
export function receiptRule(name:string,recipients:string[],{bucket,topicArn}:{bucket:string;topicArn:string}) {
  return { Name:name, Enabled:true, TlsPolicy:'Optional' as const, ScanEnabled:true, Recipients:[...recipients].sort(), Actions:[{S3Action:{BucketName:bucket,ObjectKeyPrefix:STAGING_PREFIX,TopicArn:topicArn}}] };
}
