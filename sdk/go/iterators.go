package tessera

import (
	"context"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strconv"
)

const iteratorPageSize = 100

// IterHolders lazily fetches holders in pages. Returning false from yield or
// cancelling ctx stops further requests. Errors are yielded once, then stop.
func (c *Client) IterHolders(ctx context.Context, assetID uint64) iter.Seq2[Holder, error] {
	return func(yield func(Holder, error) bool) {
		offset := 0
		for {
			if err := ctx.Err(); err != nil {
				var zero Holder
				yield(zero, err)
				return
			}
			pageOffset, pageLimit := offset, iteratorPageSize
			page, err := c.GetAssetHolders(ctx, assetID, &PaginationParams{Offset: &pageOffset, Limit: &pageLimit})
			if err != nil {
				var zero Holder
				yield(zero, err)
				return
			}
			for _, holder := range page {
				if !yield(holder, nil) {
					return
				}
			}
			if len(page) < iteratorPageSize {
				return
			}
			offset += len(page)
		}
	}
}

// IterEvents lazily fetches the asset's diagnostic events in pages. The API
// snapshot is bounded; pagination still lets callers process large snapshots
// without allocating the complete response in the SDK.
func (c *Client) IterEvents(ctx context.Context, assetID uint64) iter.Seq2[DiagnosticEvent, error] {
	return func(yield func(DiagnosticEvent, error) bool) {
		offset := 0
		for {
			if err := ctx.Err(); err != nil {
				var zero DiagnosticEvent
				yield(zero, err)
				return
			}
			pageOffset, pageLimit := offset, iteratorPageSize
			params := url.Values{}
			params.Set("include_diagnostics", "true")
			params.Set("offset", strconv.Itoa(pageOffset))
			params.Set("limit", strconv.Itoa(pageLimit))
			body, err := c.executeRequest(ctx, http.MethodGet,
				fmt.Sprintf("/v1/assets/%d/events", assetID), params, nil)
			if err != nil {
				var zero DiagnosticEvent
				yield(zero, err)
				return
			}
			response, err := decode[AssetEventsResponse](body, "asset events")
			if err != nil {
				var zero DiagnosticEvent
				yield(zero, err)
				return
			}
			for _, event := range response.Diagnostics {
				if !yield(event, nil) {
					return
				}
			}
			if len(response.Diagnostics) < iteratorPageSize {
				return
			}
			offset += len(response.Diagnostics)
		}
	}
}
