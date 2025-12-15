import styled from '@emotion/styled';

import {Tooltip} from '@sentry/scraps/tooltip';

import {SectionHeading} from 'sentry/components/charts/styles';
import TimeSince from 'sentry/components/timeSince';
import {t} from 'sentry/locale';
import type {Organization} from 'sentry/types/organization';
import getDuration from 'sentry/utils/duration/getDuration';
import type {OurLogsResponseItem} from 'sentry/views/explore/logs/types';
import type {TraceMetaQueryResults} from 'sentry/views/performance/newTraceDetails/traceApi/useTraceMeta';
import type {RepresentativeTraceEvent} from 'sentry/views/performance/newTraceDetails/traceApi/utils';
import {TraceDrawerComponents} from 'sentry/views/performance/newTraceDetails/traceDrawer/details/styles';
import {
  isEAPError,
  isEAPTraceNode,
  isTraceError,
} from 'sentry/views/performance/newTraceDetails/traceGuards';
import {TraceTree} from 'sentry/views/performance/newTraceDetails/traceModels/traceTree';
import {useTraceQueryParams} from 'sentry/views/performance/newTraceDetails/useTraceQueryParams';

type MetaDataProps = {
  children: React.ReactNode;
  headingText: string;
  rightAlignBody?: boolean;
};

function MetaSection({headingText, rightAlignBody, children}: MetaDataProps) {
  return (
    <HeaderInfo>
      <StyledSectionHeading>{headingText}</StyledSectionHeading>
      <SectionBody alignment={rightAlignBody}>{children}</SectionBody>
    </HeaderInfo>
  );
}

const HeaderInfo = styled('div')`
  white-space: nowrap;
`;

const StyledSectionHeading = styled(SectionHeading)`
  font-size: ${p => p.theme.fontSize.sm};
  margin: 0;
`;

const SectionBody = styled('div')<{alignment?: boolean}>`
  font-size: ${p => p.theme.fontSize.xl};
  text-align: ${p => (p.alignment ? 'right' : 'left')};
  padding: ${p => p.theme.space.xs} 0;
  max-height: 32px;
`;

interface MetaProps {
  logs: OurLogsResponseItem[] | undefined;
  meta: TraceMetaQueryResults['data'];
  metrics: {count: number} | undefined;
  organization: Organization;
  representativeEvent: RepresentativeTraceEvent;
  tree: TraceTree;
}

function getRootDuration(event: TraceTree.TraceEvent | null) {
  if (!event || isEAPError(event) || isTraceError(event)) {
    return '\u2014';
  }

  return getDuration(
    ('timestamp' in event ? event.timestamp : event.end_timestamp) -
      event.start_timestamp,
    2,
    true
  );
}

export function Meta(props: MetaProps) {
  const traceNode = props.tree.root.children[0];
  const {timestamp} = useTraceQueryParams();

  let spansCount = 0;
  let loadedSpansCount = 0;
  let totalSpansCount = 0;
  if (
    traceNode &&
    isEAPTraceNode(traceNode) &&
    props.meta?.span_count &&
    props.tree.eap_spans_count !== props.meta.span_count
  ) {
    loadedSpansCount = props.tree.eap_spans_count;
    totalSpansCount = props.meta.span_count;
    spansCount = totalSpansCount;
  } else if (traceNode && isEAPTraceNode(traceNode)) {
    spansCount = props.tree.eap_spans_count;
  } else if (props.meta?.span_count) {
    spansCount = props.meta.span_count;
  }

  const uniqueIssuesCount = traceNode ? TraceTree.UniqueIssues(traceNode).length : 0;

  // If there is no trace data, use the timestamp from the query params as an approximation for
  // the age of the trace.
  const ageStartTimestamp =
    traceNode?.space[0] ?? (timestamp ? timestamp * 1000 : undefined);

  const hasDifferentSpansCount = loadedSpansCount !== 0 && totalSpansCount !== 0;
  const hasSpans = spansCount > 0 || loadedSpansCount > 0 || totalSpansCount > 0;
  const hasLogs = (props.logs?.length ?? 0) > 0;

  return (
    <MetaWrapper>
      <MetaSection headingText={t('Issues')}>
        {uniqueIssuesCount && traceNode ? (
          <TraceDrawerComponents.IssuesLink node={traceNode}>
            {uniqueIssuesCount}
          </TraceDrawerComponents.IssuesLink>
        ) : (
          uniqueIssuesCount
        )}
      </MetaSection>
      {hasSpans ? (
        <MetaSection headingText={t('Spans')}>
          <Tooltip
            disabled={!hasDifferentSpansCount}
            showUnderline
            title={t('Showing %s of %s spans', loadedSpansCount, totalSpansCount)}
          >
            {spansCount}
          </Tooltip>
        </MetaSection>
      ) : null}
      {ageStartTimestamp ? (
        <MetaSection headingText={t('Age')}>
          <TimeSince
            unitStyle="extraShort"
            date={new Date(ageStartTimestamp)}
            tooltipShowSeconds
            suffix=""
          />
        </MetaSection>
      ) : null}
      {hasSpans ? (
        <MetaSection headingText={t('Root Duration')} rightAlignBody>
          {getRootDuration(props.representativeEvent.event as TraceTree.TraceEvent)}
        </MetaSection>
      ) : hasLogs ? (
        <MetaSection rightAlignBody headingText={t('Logs')}>
          {props.meta && 'logs' in props.meta
            ? props.meta.logs
            : (props.logs?.length ?? 0)}
        </MetaSection>
      ) : null}
    </MetaWrapper>
  );
}

const MetaWrapper = styled('div')`
  display: flex;
  align-items: center;
  gap: ${p => p.theme.space.xl};

  ${HeaderInfo} {
    min-height: 0;
  }

  ${SectionBody} {
    padding: 0;
  }
`;
